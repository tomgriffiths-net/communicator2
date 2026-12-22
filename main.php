<?php
require_once __DIR__ . "/protocol.php";

/**
 * Communicator 2: talks to communicator2_server on this PC and others.
 *
 * The functions here never throw: when something goes wrong they log it and return null (or false), and the reason is
 * put in $error if you pass one. For example:
 *
 *   $coins = communicator2::call("deebee.get", ["default", "users/tom/coins"], "192.168.1.22", error: $error);
 *   if($error !== null){ ... }
 *
 * call() keeps a connection open to each address and reuses it. For more control, connect() gives a communicator2_connection
 * (see protocol.php), whose methods throw communicator2_exception instead.
 *
 * Addresses default to this PC, ports to this PC's communicator2_server port (8090 if that isn't installed), and keys to this PC's own:
 * pass $key for a PC with a different password (communicator2::keyFromPassword() makes one, or give the hex from its key setting).
 */
class communicator2{
    /** @var array<string, communicator2_connection> Open connections for call(), by address, port and key. */
    private static array $pool = [];

    public static function init():void{
        foreach(['name' => (gethostname() ?: "unknown"), 'encryption' => true] as $name => $value){
            if(!settings::isset($name) && !settings::set($name, $value)){
                mklog(2, "Failed to set default setting " . $name);
            }
        }
        if(settings::read('encryption') !== false && !extensions::ensure('sodium')){
            mklog(2, "The sodium extension (for encryption) isn't enabled, an attempt has been made to enable it, please restart for the change to take effect.");
        }
        if(!settings::isset('key')){
            if(!settings::set('key', bin2hex(communicator2_frame::key("password"))) || !settings::set('defaultPassword', true)){
                mklog(2, "Failed to set the default password");
            }
        }
        if(settings::read('defaultPassword') === true){
            mklog(2, "Communicator2 is using the default password \"password\", set one with: communicator2 password");
        }
    }

    public static function command($line):void{
        $parsed = cli::parseLine((string) $line);
        $args = $parsed['args'];
        $action = strtolower($args[0] ?? "");
        // -p asks for the other PC's password, for one that doesn't use the same password as this one.
        $key = null;
        if(in_array("p", $parsed['options'], true) && in_array($action, ["ping", "list", "put", "get", "putfolder", "getfolder", "call"], true)){
            $password = self::askPassword("Enter the communicator2 password of " . ($args[1] ?? "that PC"));
            if($password === null){
                return;
            }
            $key = communicator2_frame::key($password);
        }
        [$ip, $port] = self::splitAddress($args[1] ?? "127.0.0.1");

        if($action === "password"){
            $password = self::askPassword("Enter the new communicator2 password for this PC", true);
            if($password !== null && self::setPassword($password)){
                echo "Password set. PCs that send to this one need to use it too.\n";
            }
        }
        elseif($action === "ping"){
            $count = max(1, (int) ($args[2] ?? 1000));
            $start = hrtime(true);
            $conn = self::connect($ip, $port, $key, $error);
            if($conn === null){
                echo "Failed: " . $error . "\n";
                return;
            }
            try{
                printf("Connected to %s, password checked both ways, %s (%.1f ms)\n", $conn->serverName, $conn->encrypted ? "encrypted" : "not encrypted", (hrtime(true) - $start) / 1e6);
                $times = $conn->ping($count);
                sort($times);
                printf("%d pings one after another: average %.3f ms, fastest %.3f ms, median %.3f ms, slowest %.3f ms\n",
                    $count, array_sum($times) / $count, $times[0], $times[intdiv($count, 2)], $times[$count - 1]);
                $total = $conn->pingPipelined($count);
                printf("%d pings sent without waiting: %.1f ms for all of them, %.4f ms each\n", $count, $total, $total / $count);
            }
            catch(Throwable $e){
                echo "Failed: " . $e->getMessage() . "\n";
            }
            $conn->close();
        }
        elseif($action === "list"){
            $files = self::listFiles($ip, $port, $key, $error);
            if($files === null){
                echo "Failed: " . $error . "\n";
                return;
            }
            $rows = array_map(fn($file) => [(string) $file['name'], !empty($file['folder']) ? "folder" : communicator2_frame::bytes($file['size'])], $files);
            echo $rows === [] ? "No files\n" : commandline_list::table(["File" => 50, "Size" => 10], $rows);
        }
        elseif($action === "put" || $action === "get"){
            [$from, $to] = [$args[2] ?? "", $args[3] ?? null];
            if(!isset($args[1]) || $from === ""){
                echo "Usage: communicator2 put <ip[:port]> <local file> [name there] / communicator2 get <ip[:port]> <name there> [local file]\n";
                return;
            }
            $lastShown = 0.0;
            $progress = function(int $done, int $total) use (&$lastShown):void{
                if(microtime(true) - $lastShown > 0.1 || $done >= $total){
                    echo files::progressTracker(max($total, 1), $done);
                    $lastShown = microtime(true);
                }
            };
            $start = microtime(true);
            $result = $action === "put"
                ? self::upload($from, $to ?? basename($from), $ip, $port, $key, $error, $progress)
                : self::download($from, $to ?? $from, $ip, $port, $key, $error, $progress);
            $seconds = microtime(true) - $start;
            echo "\n";
            if($result === null){
                echo ($action === "put" ? "Upload" : "Download") . " failed: " . $error . "\n";
                return;
            }
            echo ($action === "put" ? "Uploaded " : "Downloaded ") . communicator2_frame::bytes($result['size']) . " in " . number_format($seconds, 2) . " s (" . communicator2_frame::rate($result['size'], $seconds) . "), xxh128 " . $result['xxh128'] . "\n";
        }
        elseif($action === "putfolder" || $action === "getfolder"){
            [$from, $to] = [$args[2] ?? "", $args[3] ?? null];
            if(!isset($args[1]) || $from === ""){
                echo "Usage: communicator2 putfolder <ip[:port]> <local folder> [name there] / communicator2 getfolder <ip[:port]> <name there> [local folder]\n";
                return;
            }
            $lastShown = 0.0;
            $lastPath = "";
            $progress = function(int $bytes, ?string $path) use (&$lastShown, &$lastPath):void{
                $lastPath = $path ?? $lastPath; // Only the first piece of each file says which file it is.
                if(microtime(true) - $lastShown > 0.1){
                    echo "\r  " . str_pad(communicator2_frame::bytes($bytes), 10) . "  " . str_pad(substr($lastPath, -60), 60);
                    $lastShown = microtime(true);
                }
            };
            $start = microtime(true);
            $result = $action === "putfolder"
                ? self::uploadFolder($from, $to ?? basename(rtrim(str_replace("\\", "/", $from), "/")), $ip, $port, $key, $error, $progress)
                : self::downloadFolder($from, $to ?? $from, $ip, $port, $key, $error, $progress);
            $seconds = microtime(true) - $start;
            echo "\r" . str_repeat(" ", 76) . "\r";
            if($result === null){
                echo ($action === "putfolder" ? "Upload" : "Download") . " failed: " . $error . "\n";
                return;
            }
            echo ($action === "putfolder" ? "Uploaded " : "Downloaded ") . $result['files'] . " files in " . $result['dirs'] . " folders, " . communicator2_frame::bytes($result['bytes']) . " in " . number_format($seconds, 2) . " s (" . communicator2_frame::rate($result['bytes'], $seconds) . ")\n";
        }
        elseif($action === "call"){
            $call = $args[2] ?? "";
            if(!isset($args[1]) || $call === ""){
                echo "Usage: communicator2 call <ip[:port]> <call> [arguments as a JSON list or object, or one piece of text]\n";
                return;
            }
            // The arguments are taken from the line as it was typed: PHP-CLI's splitting on spaces and quotes would break JSON apart.
            $rest = preg_match('/^\s*\S+\s+\S+\s+\S+\s*(.*)$/s', (string) $line, $match) === 1 ? $match[1] : "";
            $rest = trim(preg_replace('/(^|\s)-p$/i', "", preg_replace('/^-p(\s|$)/i', "", trim($rest))));
            if($rest === ""){
                $callArgs = [];
            }
            else{
                // A JSON list or object is the arguments, anything else is one text argument: call 192.168.1.22 cli.command pkgmgr list
                $decoded = json_decode($rest, true);
                $callArgs = is_array($decoded) ? $decoded : [$rest];
            }
            $result = self::call($call, $callArgs, $ip, $port, $key, $error);
            if($error !== null){
                echo "Failed: " . $error . "\n";
            }
            elseif(is_string($result)){
                // Text (such as a command's output) is shown as it is.
                echo $result . (str_ends_with($result, "\n") ? "" : "\n");
            }
            else{
                echo json_encode($result, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE) . "\n";
            }
        }
        else{
            echo "communicator2 password                                    Set this PC's password\n";
            echo "communicator2 ping <ip[:port]> [count]                    Time requests to a PC\n";
            echo "communicator2 put <ip[:port]> <local file> [name there]   Upload into its files folder\n";
            echo "communicator2 get <ip[:port]> <name there> [local file]   Download from its files folder\n";
            echo "communicator2 putfolder <ip[:port]> <local folder> [name there]   Upload a folder into its files folder\n";
            echo "communicator2 getfolder <ip[:port]> <name there> [local folder]   Download a folder from its files folder\n";
            echo "communicator2 list <ip[:port]>                            List its files folder\n";
            echo "communicator2 call <ip[:port]> <call> [arguments]         Run a call. The arguments are a JSON list or object, or else one piece of text:\n";
            echo "                                                              communicator2 call 127.0.0.1 deebee.get [\"default\",\"key\"]\n";
            echo "                                                              communicator2 call 127.0.0.1 cli.command pkgmgr list\n";
            echo "Add -p to any of these to type the other PC's password, if it isn't the same as this one's.\n";
        }
    }

    // Talking to other PCs

    /**
     * Runs a call and returns what it returned. Uses a connection kept open from an earlier call to the same address when there is one.
     * If that connection turns out to have been closed (the other PC restarted, say) before any answer arrived, it's tried once more on a new one.
     *
     * @param array $args The call's arguments: a list for positional ones, or names => values for named ones.
     * @param string|null $key The other PC's key (32 bytes, or 64 hex characters), null for this PC's.
     * @param string|null $error Set to why it failed, or null if it worked.
     * @param float|null $timeout Seconds to wait for the answer: null for 120, 0 for no limit. A call that runs out of time
     *                            isn't tried again, as it may still be running on the other PC.
     * @return mixed What the call returned, or null if it failed (check $error to tell a failure from a call that returns null).
     */
    public static function call(string $call, array $args=[], string $ip="127.0.0.1", ?int $port=null, ?string $key=null, ?string &$error=null, ?float $timeout=null):mixed{
        $error = null;
        $port ??= self::localPort();
        $key = self::resolveKey($key, $error);
        if($key === null){
            return self::failed("Couldn't run " . $call . " on " . $ip . ":" . $port, $error);
        }
        // Code running inside this PC's server (a handler or task) calling that same server: a connection would wait for ever,
        // as the server can't answer until that code has finished, so the call is run directly instead.
        if(self::isOwnServer($ip, $port)){
            $result = communicator2_server::runLocal($call, $args, $error);
            return $error === null ? $result : self::failed("Couldn't run " . $call . " on this PC", $error);
        }
        $error = self::loopError($ip, $port);
        if($error !== null){
            return self::failed("Couldn't run " . $call, $error);
        }
        $poolKey = $ip . ":" . $port . ":" . md5($key);

        $conn = self::$pool[$poolKey] ?? null;
        if($conn !== null && !$conn->isIdle()){
            // Something is waiting on a connection that should be quiet, or it was closed: don't use it.
            $conn->close();
            unset(self::$pool[$poolKey]);
            $conn = null;
        }

        for($attempt = 1; $attempt <= 2; $attempt++){
            $reused = $conn !== null;
            try{
                $conn ??= self::$pool[$poolKey] = new communicator2_connection($ip, $port, $key, self::getName(), encrypt: self::wantsEncryption(), answerTimeout: $timeout);
                $conn->setTimeout($timeout);
                $conn->via = self::via();
                return $conn->call($call, $args);
            }
            catch(communicator2_timeout $e){
                // The answer may still come later, so the connection can't be used for anything else.
                $conn?->close();
                unset(self::$pool[$poolKey]);
                $error = $e->getMessage();
                break;
            }
            catch(communicator2_closed $e){
                unset(self::$pool[$poolKey]);
                $error = $e->getMessage();
                // Only a kept connection that closed before any of the answer arrived is tried again, so a call never runs twice.
                if(!$reused || $conn->replyBytes > 0){
                    break;
                }
                $conn = null;
            }
            catch(Throwable $e){
                $error = $e->getMessage();
                // An error the server sent back leaves the connection fine, anything else might not have.
                if(!($e instanceof communicator2_exception) || $conn === null || !$conn->isIdle()){
                    unset(self::$pool[$poolKey]);
                }
                break;
            }
        }
        return self::failed("Couldn't run " . $call . " on " . $ip . ":" . $port, $error);
    }

    /**
     * Runs many calls at once and returns all their results. Calls to the same PC go down one connection without waiting
     * for each answer, and calls to different PCs are sent to all of them before any answers are read, so they run at the same time.
     * It takes about as long as the slowest PC needs for its calls, rather than one network round trip per call.
     *
     *   $results = communicator2::callMany([
     *       'coins' => ["deebee.get", ["default", "users/tom/coins"]],
     *       'level' => ["deebee.get", ["default", "users/tom/level"]],
     *       'node1' => ["mcservers.getStats", ["001"], "192.168.1.22"],
     *   ], $errors);
     *
     * @param array $calls Any keys => [call, args, ip, port, key]. Everything after the call is optional, with the same defaults as call().
     * @param array|null $errors Set to the same keys => why that call failed, or null for each one that worked.
     * @param float|null $timeout Seconds to wait for each PC's answers: null for 120, 0 for no limit.
     * @return array The same keys, in the same order => what each call returned (null for one that failed). One failing doesn't stop the others.
     */
    public static function callMany(array $calls, ?array &$errors=null, ?float $timeout=null):array{
        $results = array_fill_keys(array_keys($calls), null);
        $errors = array_fill_keys(array_keys($calls), null);
        $names = [];

        // Sort the calls by PC. Calls to this PC's own server from inside it run directly, as with call().
        $groups = [];
        foreach($calls as $index => $entry){
            if(!is_array($entry) || !is_string($entry[0] ?? null) || !is_array($entry[1] ?? []) || !is_string($entry[2] ?? "") || !is_int($entry[3] ?? 0)){
                $errors[$index] = "each call must be [call, args, ip, port, key]";
                continue;
            }
            [$call, $args, $ip, $port] = [$entry[0], $entry[1] ?? [], $entry[2] ?? "127.0.0.1", $entry[3] ?? self::localPort()];
            $names[$index] = $call . " on " . $ip . ":" . $port;
            $key = self::resolveKey($entry[4] ?? null, $errors[$index]);
            if($key === null){
                continue;
            }
            if(self::isOwnServer($ip, $port)){
                $results[$index] = communicator2_server::runLocal($call, $args, $errors[$index]);
                continue;
            }
            $errors[$index] = self::loopError($ip, $port);
            if($errors[$index] !== null){
                continue;
            }
            $group = $ip . ":" . $port . ":" . md5($key);
            $groups[$group] ??= ['ip' => $ip, 'port' => $port, 'key' => $key, 'calls' => []];
            $groups[$group]['calls'][$index] = [$call, $args];
        }

        // Send to every PC before reading any answers, so they all work at the same time.
        $sent = [];
        foreach($groups as $group => $info){
            $sent[$group] = self::sendGroup($group, $info, $timeout);
        }

        foreach($sent as $group => $sending){
            // A kept connection that turns out to have been closed before any answer came is tried once more, as call() does.
            for($attempt = 1; $attempt <= 2; $attempt++){
                if(is_string($sending)){
                    foreach($groups[$group]['calls'] as $index => $call){
                        $errors[$index] = $sending;
                    }
                    break;
                }
                [$conn, $ids, $reused] = $sending;
                $responses = [];
                try{
                    $conn->collectCalls($ids, $responses);
                }
                catch(Throwable $e){
                    $conn->close();
                    unset(self::$pool[$group]);
                    if($e instanceof communicator2_closed && $reused && $responses === [] && $conn->replyBytes === 0 && $attempt === 1){
                        $sending = self::sendGroup($group, $groups[$group], $timeout);
                        continue;
                    }
                    foreach($ids as $index => $id){
                        if(!isset($responses[$index])){
                            $errors[$index] = $e->getMessage();
                        }
                    }
                }
                foreach($responses as $index => $response){
                    if(!empty($response['ok'])){
                        $results[$index] = $response['result'] ?? null;
                    }
                    else{
                        $errors[$index] = (string) ($response['error'] ?? "the call failed without saying why");
                    }
                }
                break;
            }
        }

        foreach($errors as $index => $error){
            if($error !== null){
                mklog(2, "Couldn't run " . ($names[$index] ?? "call " . $index) . ": " . $error);
            }
        }
        return $results;
    }

    /**
     * Sends one PC's share of callMany() on its kept connection (or a new one).
     *
     * @return array|string [connection, request ids, whether the connection was a kept one], or why it couldn't be sent.
     */
    private static function sendGroup(string $group, array $info, ?float $timeout):array|string{
        $conn = self::$pool[$group] ?? null;
        if($conn !== null && !$conn->isIdle()){
            $conn->close();
            unset(self::$pool[$group]);
            $conn = null;
        }
        for($attempt = 1; $attempt <= 2; $attempt++){
            $reused = $conn !== null;
            try{
                $conn ??= self::$pool[$group] = new communicator2_connection($info['ip'], $info['port'], $info['key'], self::getName(), encrypt: self::wantsEncryption(), answerTimeout: $timeout);
                $conn->setTimeout($timeout);
                $conn->via = self::via();
                return [$conn, $conn->sendCalls($info['calls']), $reused];
            }
            catch(Throwable $e){
                $conn?->close();
                unset(self::$pool[$group]);
                $conn = null;
                if(!($e instanceof communicator2_closed) || !$reused){
                    return $e->getMessage();
                }
            }
        }
        return "couldn't send to " . $info['ip'] . ":" . $info['port'];
    }

    /**
     * Opens a new connection, for anything the other functions don't cover. Close it when done.
     * Its methods throw communicator2_exception when something goes wrong.
     *
     * @return communicator2_connection|null Null if it couldn't connect (the reason is logged and put in $error).
     */
    public static function connect(string $ip="127.0.0.1", ?int $port=null, ?string $key=null, ?string &$error=null):?communicator2_connection{
        $error = null;
        $port ??= self::localPort();
        $key = self::resolveKey($key, $error);
        if($key === null){
            return self::failed("Couldn't connect to " . $ip . ":" . $port, $error);
        }
        if(self::isOwnServer($ip, $port)){
            $error = "code running inside the server can't open a connection to it, it would wait for itself (call() works, it runs the call directly)";
            return self::failed("Couldn't connect to " . $ip . ":" . $port, $error);
        }
        $error = self::loopError($ip, $port);
        if($error !== null){
            return self::failed("Couldn't connect to " . $ip . ":" . $port, $error);
        }
        try{
            $conn = new communicator2_connection($ip, $port, $key, self::getName(), encrypt: self::wantsEncryption());
            $conn->via = self::via();
            return $conn;
        }
        catch(Throwable $e){
            $error = $e->getMessage(); // Already says where it couldn't connect to.
            mklog(2, $error);
            return null;
        }
    }

    /**
     * Runs a PHP-CLI command on a PC, like typing it there. cli.command is only allowed from the PC itself unless its server's
     * localOnlyCalls setting says otherwise.
     *
     * @param bool $returnOutput Return what the command printed instead of whether it worked.
     * @return bool|string|null Whether it worked (or its output), or null if it couldn't be run.
     */
    public static function runCommand(string $line, bool $returnOutput=false, string $ip="127.0.0.1", ?int $port=null, ?string $key=null, ?string &$error=null, ?float $timeout=null):bool|string|null{
        return self::call($returnOutput ? "cli.commandOutput" : "cli.command", [$line], $ip, $port, $key, $error, $timeout);
    }

    /**
     * Runs a piece of PHP code on a PC and returns its value, like v1's runfunction: runFunction("mcservers::serverDir('001')").
     * cli.eval is turned off on every server unless its disabledCalls setting is changed, and only allowed from the PC itself.
     * Prefer a handler: PHP keeps the text of every piece of code it evaluates until the process ends.
     *
     * @return mixed What the code returned, or null if it failed.
     */
    public static function runFunction(string $code, string $ip="127.0.0.1", ?int $port=null, ?string $key=null, ?string &$error=null, ?float $timeout=null):mixed{
        return self::call("cli.eval", [$code], $ip, $port, $key, $error, $timeout);
    }

    /**
     * Times a request to a PC.
     *
     * @return float|null Milliseconds for one request on an open connection, or null if it failed.
     */
    public static function ping(string $ip="127.0.0.1", ?int $port=null, ?string $key=null, ?string &$error=null):?float{
        $start = hrtime(true);
        self::call("ping", [], $ip, $port, $key, $error);
        return $error === null ? (hrtime(true) - $start) / 1e6 : null;
    }

    /**
     * Uploads a file into another PC's communicator2_server files folder.
     *
     * @param callable|null $progress Called as $progress(int $done, int $total) while it's sent.
     * @return array|null ['size', 'xxh128'] when it arrived intact, or null if it failed.
     */
    public static function upload(string $localFile, string $remoteName, string $ip="127.0.0.1", ?int $port=null, ?string $key=null, ?string &$error=null, ?callable $progress=null, bool $overwrite=true):?array{
        return self::transfer("upload", fn(communicator2_connection $conn) => $conn->put($localFile, $remoteName, $progress, $overwrite), $remoteName, $ip, $port, $key, $error);
    }

    /**
     * Downloads a file from another PC's communicator2_server files folder.
     *
     * @param callable|null $progress Called as $progress(int $done, int $total) while it arrives.
     * @return array|null ['size', 'xxh128'] when it arrived intact, or null if it failed.
     */
    public static function download(string $remoteName, string $localFile, string $ip="127.0.0.1", ?int $port=null, ?string $key=null, ?string &$error=null, ?callable $progress=null):?array{
        return self::transfer("download", fn(communicator2_connection $conn) => $conn->get($remoteName, $localFile, $progress), $remoteName, $ip, $port, $key, $error);
    }

    /**
     * Lists another PC's communicator2_server files folder.
     *
     * @return array|null A list of ['name', 'size'], or null if it failed.
     */
    public static function listFiles(string $ip="127.0.0.1", ?int $port=null, ?string $key=null, ?string &$error=null):?array{
        $conn = self::connect($ip, $port, $key, $error);
        if($conn === null){
            return null;
        }
        try{
            return $conn->listFiles();
        }
        catch(Throwable $e){
            $error = $e->getMessage();
            return self::failed("Couldn't list the files on " . $ip, $error);
        }
        finally{
            $conn->close();
        }
    }

    /**
     * Uploads a folder, with everything in it, into a folder (by name) in another PC's communicator2_server files folder.
     *
     * @param callable|null $progress Called as $progress(int $bytesSent, ?string $path) while it's sent.
     * @return array|null ['files', 'dirs', 'bytes'] when everything arrived intact, or null if it failed.
     */
    public static function uploadFolder(string $localDir, string $remoteName, string $ip="127.0.0.1", ?int $port=null, ?string $key=null, ?string &$error=null, ?callable $progress=null, bool $overwrite=true, ?callable $filter=null):?array{
        return self::sendFiles("files.putFolder", [$remoteName, $overwrite], $localDir, null, $ip, $port, $key, $error, $progress, $filter);
    }

    /**
     * Downloads a folder (by name) from another PC's communicator2_server files folder, with everything in it.
     *
     * @param callable|null $progress Called as $progress(int $bytesReceived, ?string $path) while it arrives.
     * @return array|null ['files', 'dirs', 'bytes'] when everything arrived intact, or null if it failed.
     */
    public static function downloadFolder(string $remoteName, string $localDir, string $ip="127.0.0.1", ?int $port=null, ?string $key=null, ?string &$error=null, ?callable $progress=null, bool $overwrite=true):?array{
        return self::receiveFiles("files.getFolder", [$remoteName], $localDir, $ip, $port, $key, $error, $progress, $overwrite);
    }

    /**
     * Sends files and folders to a call that receives them: a package's handler marked 'receives' (see communicator2_server).
     *
     * @param string $localDir The folder the files are in.
     * @param array|null $paths Files and folders in it to send (relative), or null for everything.
     * @param callable|null $filter Leaves files and folders out, see communicator2_files::read().
     * @return mixed What the receiving handler's sink returned, or null if it failed (check $error).
     */
    public static function sendFiles(string $call, array $args, string $localDir, ?array $paths=null, string $ip="127.0.0.1", ?int $port=null, ?string $key=null, ?string &$error=null, ?callable $progress=null, ?callable $filter=null):mixed{
        return self::withConnection("Couldn't send files to " . $call, $ip, $port, $key, $error, function(communicator2_connection $conn) use ($call, $args, $localDir, $paths, $progress, $filter){
            return self::result($conn->sendFiles($call, $args, communicator2_files::read($localDir, $paths, filter: $filter), $progress));
        });
    }

    /**
     * Receives files from a call that sends them (a package's handler that returns communicator2_files::read(...)) into a folder.
     *
     * @return array|null ['files', 'dirs', 'bytes'] when everything arrived intact, or null if it failed.
     */
    public static function receiveFiles(string $call, array $args, string $localDir, string $ip="127.0.0.1", ?int $port=null, ?string $key=null, ?string &$error=null, ?callable $progress=null, bool $overwrite=true):?array{
        return self::withConnection("Couldn't receive files from " . $call, $ip, $port, $key, $error, function(communicator2_connection $conn) use ($call, $args, $localDir, $progress, $overwrite){
            return $conn->receiveFiles($call, $args, new communicator2_folder_writer($localDir, $overwrite), $progress);
        });
    }

    /**
     * Passes a stream of files from one PC straight to another, through this one: such as moving a server between two other PCs.
     * Each piece is sent on as soon as it arrives, so this PC receives and sends at the same time and keeps nothing.
     * Use named arguments for the ports and keys: relay("mcservers.moveSend", ["001"], "192.168.1.22", "mcservers.moveReceive", ["001"], "192.168.1.30", toKey: $key)
     *
     * @return mixed What the receiving side returned, or null if it failed (check $error). Nothing is left half-written on the receiving PC.
     */
    public static function relay(string $fromCall, array $fromArgs, string $fromIp, string $toCall, array $toArgs, string $toIp, ?int $fromPort=null, ?string $fromKey=null, ?int $toPort=null, ?string $toKey=null, ?string &$error=null, ?callable $progress=null):mixed{
        $from = self::connect($fromIp, $fromPort, $fromKey, $error);
        if($from === null){
            return null;
        }
        $result = self::withConnection("Couldn't relay " . $fromCall . " to " . $toCall, $toIp, $toPort, $toKey, $error, function(communicator2_connection $to) use ($from, $fromCall, $fromArgs, $toCall, $toArgs, $progress){
            return self::result($to->sendFiles($toCall, $toArgs, $from->streamFiles($fromCall, $fromArgs), $progress));
        });
        $from->close();
        return $result;
    }

    /** Opens a connection, runs $do with it, closes it. Null (logged, reason in $error) if anything failed. */
    private static function withConnection(string $what, string $ip, ?int $port, ?string $key, ?string &$error, callable $do):mixed{
        $conn = self::connect($ip, $port, $key, $error);
        if($conn === null){
            return null;
        }
        try{
            return $do($conn);
        }
        catch(Throwable $e){
            $error = $e->getMessage();
            return self::failed($what . " (" . $ip . ")", $error);
        }
        finally{
            $conn->close();
        }
    }

    /** The result from a final response, or an exception with its error. */
    private static function result(array $response):mixed{
        if(empty($response['ok'])){
            throw new communicator2_exception((string) ($response['error'] ?? "it failed without saying why"));
        }
        return $response['result'] ?? null;
    }

    /** Closes the connections call() keeps open. */
    public static function closeAll():void{
        foreach(self::$pool as $conn){
            $conn->close();
        }
        self::$pool = [];
    }

    private static function transfer(string $what, callable $do, string $name, string $ip, ?int $port, ?string $key, ?string &$error):?array{
        $conn = self::connect($ip, $port, $key, $error);
        if($conn === null){
            return null;
        }
        try{
            $result = $do($conn);
            if(empty($result['ok'])){
                $error = (string) ($result['error'] ?? "no reason given");
                return self::failed("Couldn't " . $what . " " . $name . " (" . $ip . ")", $error);
            }
            return ['size' => $result['size'], 'xxh128' => $result['xxh128']];
        }
        catch(Throwable $e){
            $error = $e->getMessage();
            return self::failed("Couldn't " . $what . " " . $name . " (" . $ip . ")", $error);
        }
        finally{
            $conn->close();
        }
    }

    private static function failed(string $what, ?string $error):null{
        mklog(2, $what . ": " . ($error ?? "unknown error"));
        return null;
    }

    // Settings and keys

    /** Whether to ask for encryption (the encryption setting, true by default). The other PC's server has the final say. */
    public static function wantsEncryption():bool{
        return settings::read('encryption') !== false;
    }

    public static function getName():string{
        $name = settings::read('name');
        return is_string($name) && $name !== "" ? $name : "unknown";
    }

    /** This PC's key (as stored, worked out from its password), as bytes. */
    public static function key():string{
        $key = @hex2bin((string) settings::read('key'));
        return is_string($key) && strlen($key) === 32 ? $key : communicator2_frame::key("password");
    }

    /** The key for a password, to keep instead of the password and pass as $key. Takes tens of milliseconds on purpose. */
    public static function keyFromPassword(string $password):string{
        return communicator2_frame::key($password);
    }

    public static function setPassword(string $password):bool{
        if(!settings::set('key', bin2hex(communicator2_frame::key($password)), true) || !settings::set('defaultPassword', false, true)){
            mklog(2, "Failed to save the password");
            return false;
        }
        self::closeAll();
        return true;
    }

    /** A key given as 32 bytes or 64 hex characters, or this PC's for null. */
    private static function resolveKey(?string $key, ?string &$error):?string{
        if($key === null){
            return self::key();
        }
        if(strlen($key) === 64 && ctype_xdigit($key)){
            return (string) hex2bin($key);
        }
        if(strlen($key) === 32){
            return $key;
        }
        $error = "the key must be 32 bytes or 64 hex characters (communicator2::keyFromPassword() makes one)";
        return null;
    }

    /** "192.168.1.22:8090" or "192.168.1.22" (this PC's server port). */
    private static function splitAddress(string $address):array{
        if(preg_match('/^(.+):(\d{1,5})$/D', $address, $match) === 1){
            return [$match[1], (int) $match[2]];
        }
        return [$address, self::localPort()];
    }

    /** Why a call from this process to $ip:$port would wait for ever (it comes back to a server that is waiting for it), or null. */
    private static function loopError(string $ip, int $port):?string{
        return class_exists('communicator2_server') ? communicator2_server::loopsBack($ip, $port) : null;
    }

    /** The servers calls from this process pass through, sent with them (empty outside a server). */
    private static function via():array{
        return class_exists('communicator2_server') ? communicator2_server::chain() : [];
    }

    /** Whether an address and port is this PC's server, running in this process. */
    private static function isOwnServer(string $ip, int $port):bool{
        return class_exists('communicator2_server') && communicator2_server::servingPort() === $port && communicator2_server::isThisPc($ip);
    }

    private static function localPort():int{
        return class_exists('communicator2_server') ? communicator2_server::port() : 8090;
    }

    private static function askPassword(string $prompt, bool $confirm=false):?string{
        echo $prompt . "\n";
        $first = user_input::await();
        if($first === ""){
            echo "No password entered\n";
            return null;
        }
        if($confirm){
            echo "Enter it again\n";
            if(user_input::await() !== $first){
                echo "The passwords didn't match, nothing changed\n";
                return null;
            }
        }
        return $first;
    }
}
