<?php
declare(strict_types=1);

/*
 * Communicator 2: the frame format and a client connection.
 *
 * This file uses nothing from PHP-CLI, so the website (or any other PHP) can include it as it is.
 *
 * Every frame is a 16-byte header, then metadata (JSON), then a body (raw bytes):
 *
 *   offset  size  field
 *   0       1     type          see the constants in communicator2_frame
 *   1       1     flags         0x01 = final (no more frames for this request id)
 *   2       2     reserved      always 0
 *   4       4     request id    odd = started by the client, 0 = the connection itself
 *   8       4     meta length   bytes of JSON after the header (0 = none)
 *   12      4     body length   bytes of raw data after the JSON
 *
 * All numbers are big-endian. Metadata + body may be at most communicator2_frame::MAX_FRAME bytes.
 * A connection starts with the client sending "CM2\0", then HELLO both ways, then AUTH both ways.
 *
 * Encryption: if both sides have the sodium extension and want it, each sends a throwaway X25519 public key ("kx") in HELLO,
 * the AUTH proofs also cover both public keys, and every frame after AUTH is sealed with ChaCha20-Poly1305:
 * the header stays readable (and is checked as additional data), the metadata and body are encrypted together
 * and followed by a 16-byte tag, and the nonce is a count of frames sent in that direction.
 * The lengths in the header are still those of the metadata and body before encryption.
 *
 * Metadata too big for one frame (a large request or result) is split across frames of the same type and request id:
 * all but the last have the CONTINUED flag (0x04) and no body, the last has the real flags, and the receiver joins the
 * pieces before decoding them. A whole message can be up to communicator2_frame::LARGEST_MESSAGE bytes.
 *
 * Strings that aren't valid UTF-8 (binary data) can't go in JSON as they are: when there are any, each is sent as
 * {"\u0000cm2bin": base64} and the metadata gets "bin": true, so the receiver turns them back into strings.
 */

class communicator2_exception extends RuntimeException{}

/** The connection closed, or couldn't be written to or read from. */
class communicator2_closed extends communicator2_exception{}

/** No answer came within the time allowed. The call may still be running on the other PC, so it isn't tried again. */
class communicator2_timeout extends communicator2_exception{}

final class communicator2_frame{
    public const PREAMBLE = "CM2\0";
    public const VERSION = 2;
    public const HEADER_BYTES = 16;
    public const MAX_FRAME = 2097152; // metadata + body, 2 MiB

    public const HELLO = 0x01;
    public const AUTH = 0x02;
    public const REQUEST = 0x10;
    public const RESPONSE = 0x11;
    public const DATA = 0x20;
    public const GOODBYE = 0x3F;

    public const FINAL = 0x01;
    public const CONTINUED = 0x04;

    /** The biggest request or result (its JSON), split across frames when it doesn't fit in one: 256 MiB. */
    public const LARGEST_MESSAGE = 268435456;

    /** The key a binary string is wrapped in. */
    private const BINARY_KEY = "\0cm2bin";

    // Room left for the metadata of a DATA frame (the final one carries the file's hash).
    public const DATA_META_ROOM = 256;

    // Bytes added to each sealed frame by encryption.
    public const SEAL_BYTES = 16;

    /** One frame. The caller keeps it within MAX_FRAME; frames() splits metadata that might not fit. */
    public static function frame(int $type, int $flags, int $id, ?array $meta=null, string $body=""):string{
        $json = $meta === null ? "" : self::json($meta);
        return pack('CCnNNN', $type, $flags, 0, $id, strlen($json), strlen($body)) . $json . $body;
    }

    /**
     * A message as one frame, or as several when its metadata doesn't fit in one (see the top of this file).
     *
     * @param int $maxFrame The other side's limit for one frame.
     * @return list<string>
     */
    public static function frames(int $type, int $flags, int $id, ?array $meta, string $body="", int $maxFrame=self::MAX_FRAME):array{
        $json = $meta === null ? "" : self::json($meta);
        if(strlen($json) + strlen($body) <= $maxFrame){
            return [pack('CCnNNN', $type, $flags, 0, $id, strlen($json), strlen($body)) . $json . $body];
        }
        if($body !== "" || strlen($json) > self::LARGEST_MESSAGE){
            throw new communicator2_exception("it's " . self::bytes(strlen($json) + strlen($body)) . ", more than the " . self::bytes(self::LARGEST_MESSAGE) . " that can be sent at once (send files as a stream of files instead)");
        }
        $pieces = str_split($json, $maxFrame);
        $last = count($pieces) - 1;
        $frames = [];
        foreach($pieces as $i => $piece){
            $frames[] = pack('CCnNNN', $type, $i < $last ? self::CONTINUED : $flags, 0, $id, strlen($piece), 0) . $piece;
        }
        return $frames;
    }

    /**
     * Metadata as JSON. Strings that aren't valid UTF-8 are wrapped (see the top of this file).
     * Throws communicator2_exception saying what can't be sent.
     */
    public static function json(array $meta):string{
        $flags = JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_PRESERVE_ZERO_FRACTION | JSON_THROW_ON_ERROR;
        try{
            return json_encode($meta, $flags);
        }
        catch(JsonException $e){
            if($e->getCode() !== JSON_ERROR_UTF8){
                throw self::jsonError($e);
            }
        }
        try{
            return json_encode(self::wrapBinary($meta) + ['bin' => true], $flags);
        }
        catch(JsonException $e){
            throw self::jsonError($e);
        }
    }

    private static function jsonError(JsonException $e):communicator2_exception{
        return new communicator2_exception(match($e->getCode()){
            JSON_ERROR_UTF8 => "it has an array key that isn't text (binary data can be a value, but not a key)",
            JSON_ERROR_INF_OR_NAN => "it has INF or NAN in it, which can't be sent",
            JSON_ERROR_DEPTH => "it has arrays nested more than 512 deep",
            JSON_ERROR_UNSUPPORTED_TYPE => "it has something that can't be sent in it, such as an open file",
            JSON_ERROR_RECURSION => "it refers to itself",
            default => "it couldn't be turned into JSON: " . $e->getMessage(),
        });
    }

    private static function wrapBinary(mixed $value):mixed{
        if(is_string($value)){
            return preg_match('//u', $value) === 1 ? $value : [self::BINARY_KEY => base64_encode($value)];
        }
        if(is_array($value)){
            foreach($value as $key => $item){
                $value[$key] = self::wrapBinary($item);
            }
        }
        return $value;
    }

    private static function unwrapBinary(mixed $value):mixed{
        if(!is_array($value)){
            return $value;
        }
        if(count($value) === 1 && isset($value[self::BINARY_KEY]) && is_string($value[self::BINARY_KEY])){
            $decoded = base64_decode($value[self::BINARY_KEY], true);
            return $decoded === false ? $value : $decoded;
        }
        foreach($value as $key => $item){
            $value[$key] = self::unwrapBinary($item);
        }
        return $value;
    }

    /**
     * Reads a 16-byte header. Throws if it describes a frame bigger than this side accepts,
     * before anything is read or allocated for it.
     *
     * @return array{type:int, flags:int, reserved:int, id:int, meta:int, body:int}
     */
    public static function header(string $bytes):array{
        $header = unpack('Ctype/Cflags/nreserved/Nid/Nmeta/Nbody', $bytes);
        if($header['meta'] + $header['body'] > self::MAX_FRAME){
            throw new communicator2_exception("a frame of " . ($header['meta'] + $header['body']) . " bytes is over the limit of " . self::MAX_FRAME);
        }
        return $header;
    }

    public static function meta(string $json):array{
        if($json === ""){
            return [];
        }
        $meta = json_decode($json, true, 520, JSON_THROW_ON_ERROR);
        if(!is_array($meta)){
            throw new communicator2_exception("frame metadata isn't a JSON object");
        }
        if(($meta['bin'] ?? null) === true){
            unset($meta['bin']);
            $meta = self::unwrapBinary($meta);
        }
        return $meta;
    }

    /**
     * The key both sides prove they know, worked out from the password. Slow on purpose (tens of milliseconds),
     * so a recorded handshake can't be used to try many passwords quickly. Keep the key rather than the password,
     * so this only happens when the password is set.
     */
    public static function key(string $password):string{
        return hash_pbkdf2('sha256', $password, 'communicator 2', 100000, 32, true);
    }

    /**
     * Proof that a side knows the key: an HMAC of both nonces, in a different order and with a different label for each side,
     * so one side's proof can't be sent back as the other's. When the connection is to be encrypted, $kx is the client's
     * public key followed by the server's, so they can't be swapped for someone else's without the proofs failing.
     */
    public static function proof(string $key, string $role, string $ownNonce, string $otherNonce, string $kx=""):string{
        return hash_hmac('sha256', 'cm2 ' . $role . $otherNonce . $ownNonce . $kx, $key, true);
    }

    /** Whether this PHP can encrypt connections (the sodium extension). */
    public static function canEncrypt():bool{
        return function_exists('sodium_crypto_kx_keypair') && function_exists('sodium_crypto_aead_chacha20poly1305_ietf_encrypt');
    }

    /** A file name for the built-in file calls: no folders, no "..", not a partly received file. */
    public static function validName(mixed $name):bool{
        return is_string($name) && preg_match('/^(?![. ])[\w. \-]{1,200}(?<![. ])$/D', $name) === 1 && !str_contains($name, "..") && !str_ends_with($name, ".cm2part");
    }

    /**
     * Read buffer off, so stream_select() sees every byte that has arrived (PHP's own buffer would hide some of it),
     * a big chunk size, so a 2 MB frame isn't written 8 KB at a time, and Nagle off where the sockets extension is there to do it.
     */
    public static function tuneSocket($stream):void{
        stream_set_read_buffer($stream, 0);
        stream_set_chunk_size($stream, 4194304);
        if(function_exists('socket_import_stream')){
            $socket = @socket_import_stream($stream);
            if($socket instanceof Socket){
                @socket_set_option($socket, SOL_TCP, TCP_NODELAY, 1);
            }
        }
    }

    public static function bytes(int|float $bytes):string{
        foreach(["B", "KB", "MB", "GB"] as $unit){
            if($bytes < 1024 || $unit === "GB"){
                return ($unit === "B" ? (string) (int) $bytes : number_format($bytes, 1)) . " " . $unit;
            }
            $bytes /= 1024;
        }
        return "";
    }

    public static function rate(int $bytes, float $seconds):string{
        return number_format($bytes / 1048576 / max($seconds, 0.000001), 1) . " MB/s";
    }
}

/**
 * Receives a stream of files: what a receiving handler returns, or what communicator2_connection::receiveFiles() writes into.
 *
 * A stream is a series of pieces, each ['meta' => ?array, 'body' => string]:
 *   - ['dir' => "a/b"] makes a folder
 *   - ['path' => "a/b/c.txt", 'size' => bytes, 'mtime' => unix time] starts a file, with its first data in the body
 *   - pieces with no meta carry more of that file
 *   - ['xxh128' => hash] is on the piece that finishes the file (the first one too, for a file that fits in one)
 * Paths are relative, use "/" and are checked with communicator2_files::validPath().
 */
interface communicator2_sink{
    /** Takes one piece. Throws to stop the transfer. */
    public function write(?array $meta, string $body):void;

    /**
     * The stream has ended. $end is the sender's summary, such as ['files' => 12, 'dirs' => 3, 'bytes' => 123456].
     * Returns what to report back (it's sent as JSON). Throws if something is missing.
     */
    public function finish(array $end):mixed;

    /** The transfer stopped part of the way through: clean up (delete half-written files). */
    public function abort():void;
}

/** Reading folders into a stream of files, and checking paths. */
final class communicator2_files{
    /** Bytes of file data in one piece, leaving room in the frame for a long path. */
    public const PIECE_BYTES = communicator2_frame::MAX_FRAME - 4096;

    /**
     * Reads files and folders as a stream of pieces (see communicator2_sink), to send with sendFiles() or return from a handler.
     * Files are read as the stream is sent, not all at once.
     *
     * Without a filter, a symbolic link to a file is sent as a copy of that file, and a symbolic link to a folder as an empty folder
     * (what it links to isn't read). A filter can leave links out: fn($path, $item) => !$item->isLink().
     *
     * @param string $baseDir The folder the paths are relative to.
     * @param array|null $paths Files and folders (relative, folders include everything in them), or null for everything in $baseDir.
     * @param callable|null $filter Called as $filter(string $path, SplFileInfo $item) for every file and folder (the path relative to
     *                              $baseDir, with "/"), including those in $paths. Return false to leave it out: a folder left out
     *                              isn't looked inside, so nothing in it is sent either.
     * @return Generator Yields the pieces, and returns ['files', 'dirs', 'bytes'].
     */
    public static function read(string $baseDir, ?array $paths=null, int $pieceBytes=self::PIECE_BYTES, ?callable $filter=null):Generator{
        $base = realpath($baseDir);
        if($base === false || !is_dir($base)){
            throw new communicator2_exception("There is no folder " . $baseDir);
        }
        $totals = ['files' => 0, 'dirs' => 0, 'bytes' => 0];
        foreach($paths ?? [""] as $path){
            $path = trim(str_replace("\\", "/", (string) $path), "/");
            if($path !== "" && !self::validPath($path)){
                throw new communicator2_exception("Can't send " . $path . ": not a usable relative path");
            }
            $full = $path === "" ? $base : $base . DIRECTORY_SEPARATOR . str_replace("/", DIRECTORY_SEPARATOR, $path);
            if($path !== "" && $filter !== null && (is_file($full) || is_dir($full)) && !$filter($path, new SplFileInfo($full))){
                continue;
            }
            if(is_file($full)){
                $totals['files']++;
                $totals['bytes'] += yield from self::readFile($full, $path, $pieceBytes);
                continue;
            }
            if(!is_dir($full)){
                throw new communicator2_exception("Can't send " . ($path === "" ? $baseDir : $path) . ": it doesn't exist");
            }
            if($path !== ""){
                $totals['dirs']++;
                yield ['meta' => ['dir' => $path], 'body' => ""];
            }
            // Folders come before what's in them. A filter is asked about each item before it's looked inside.
            $relativeTo = function(SplFileInfo $item) use ($full, $path):string{
                return ltrim(($path === "" ? "" : $path . "/") . str_replace(DIRECTORY_SEPARATOR, "/", substr($item->getPathname(), strlen($full) + 1)), "/");
            };
            $walk = new RecursiveDirectoryIterator($full, FilesystemIterator::SKIP_DOTS);
            if($filter !== null){
                $walk = new RecursiveCallbackFilterIterator($walk, fn(SplFileInfo $item) => (bool) $filter($relativeTo($item), $item));
            }
            $items = new RecursiveIteratorIterator($walk, RecursiveIteratorIterator::SELF_FIRST);
            foreach($items as $item){
                $relative = $relativeTo($item);
                if(!self::validPath($relative)){
                    throw new communicator2_exception("Can't send " . $relative . ": its name can't be used on every PC");
                }
                if($item->isDir()){
                    $totals['dirs']++;
                    yield ['meta' => ['dir' => $relative], 'body' => ""];
                }
                elseif($item->isFile()){
                    $totals['files']++;
                    $totals['bytes'] += yield from self::readFile($item->getPathname(), $relative, $pieceBytes);
                }
            }
        }
        return $totals;
    }

    /** @return Generator Yields one file's pieces, returns its size. */
    private static function readFile(string $full, string $relative, int $pieceBytes):Generator{
        $file = @fopen($full, "rb");
        $size = @filesize($full);
        if($file === false || $size === false){
            throw new communicator2_exception("Couldn't read " . $relative);
        }
        try{
            $hash = hash_init('xxh128');
            $meta = ['path' => $relative, 'size' => $size, 'mtime' => (int) @filemtime($full)];
            $done = 0;
            do{
                $length = min($pieceBytes, $size - $done);
                $data = $length > 0 ? fread($file, $length) : "";
                if(!is_string($data) || strlen($data) !== $length){
                    throw new communicator2_exception("Couldn't read all of " . $relative . " (did it change while being sent?)");
                }
                hash_update($hash, $data);
                $done += $length;
                if($done >= $size){
                    $meta = ($meta ?? []) + ['xxh128' => hash_final($hash)];
                }
                yield ['meta' => $meta, 'body' => $data];
                $meta = null;
            } while($done < $size);
        }
        finally{
            fclose($file);
        }
        return $size;
    }

    /**
     * A relative path that is safe to write on Windows and Linux: "/" between parts, no "." or ".." parts,
     * no drive letters or characters Windows can't use, no reserved names such as CON, nothing ending in .cm2part.
     */
    public static function validPath(mixed $path):bool{
        if(!is_string($path) || $path === "" || strlen($path) > 1000 || preg_match('/[\x00-\x1f\\\\:*?"<>|]/', $path) === 1){
            return false;
        }
        foreach(explode("/", $path) as $part){
            if($part === "" || $part === "." || $part === ".." || str_ends_with($part, " ") || str_ends_with($part, ".") || str_ends_with($part, ".cm2part")
                || preg_match('/^(con|prn|aux|nul|com\d|lpt\d)(\..*)?$/i', $part) === 1){
                return false;
            }
        }
        return true;
    }
}

/**
 * Writes a stream of files into a folder. Each file is written as name.cm2part and only renamed once its size and hash
 * have been checked, and it gets the sender's modified time.
 */
final class communicator2_folder_writer implements communicator2_sink{
    private string $base;
    /** @var resource|null */
    private $file = null;
    private string $path = "";
    private string $target = "";
    private string $part = "";
    private int $size = 0;
    private int $written = 0;
    private int $mtime = 0;
    private $hash = null;
    private int $files = 0;
    private int $dirs = 0;
    private int $bytes = 0;

    /** @param bool $overwrite Replace files that are already there (otherwise the transfer stops at the first one). */
    public function __construct(string $baseDir, private bool $overwrite=true){
        if(!is_dir($baseDir) && !@mkdir($baseDir, 0777, true)){
            throw new communicator2_exception("Couldn't create the folder " . $baseDir);
        }
        $this->base = (string) realpath($baseDir);
    }

    public function write(?array $meta, string $body):void{
        if(isset($meta['dir'])){
            $dir = $this->fullPath($meta['dir']);
            if(!is_dir($dir) && !@mkdir($dir, 0777, true)){
                throw new communicator2_exception("Couldn't create the folder " . $meta['dir']);
            }
            $this->dirs++;
            return;
        }
        if(isset($meta['path'])){
            if($this->file !== null){
                throw new communicator2_exception("A new file started before " . $this->path . " was complete");
            }
            if(!is_int($meta['size'] ?? null) || $meta['size'] < 0){
                throw new communicator2_exception("No usable size for " . $meta['path']);
            }
            $this->target = $this->fullPath($meta['path']);
            if(!$this->overwrite && file_exists($this->target)){
                throw new communicator2_exception($meta['path'] . " is already there");
            }
            $folder = dirname($this->target);
            if(!is_dir($folder) && !@mkdir($folder, 0777, true)){
                throw new communicator2_exception("Couldn't create the folder for " . $meta['path']);
            }
            $this->part = $this->target . ".cm2part";
            $file = @fopen($this->part, "wb");
            if($file === false){
                throw new communicator2_exception("Couldn't create " . $meta['path']);
            }
            $this->file = $file;
            $this->path = $meta['path'];
            $this->size = $meta['size'];
            $this->mtime = (int) ($meta['mtime'] ?? 0);
            $this->written = 0;
            $this->hash = hash_init('xxh128');
        }
        if($this->file === null){
            if($body !== "" || $meta !== null){
                throw new communicator2_exception("File data arrived without a file being started");
            }
            return;
        }
        if($body !== ""){
            $this->written += strlen($body);
            if($this->written > $this->size){
                throw new communicator2_exception("More data than expected for " . $this->path);
            }
            if(fwrite($this->file, $body) !== strlen($body)){
                throw new communicator2_exception("Couldn't write " . $this->path . " (is the disk full?)");
            }
            hash_update($this->hash, $body);
        }
        if(isset($meta['xxh128'])){
            $this->finishFile((string) $meta['xxh128']);
        }
    }

    private function finishFile(string $expected):void{
        fclose($this->file);
        $this->file = null;
        if($this->written !== $this->size || !hash_equals($expected, hash_final($this->hash))){
            @unlink($this->part);
            throw new communicator2_exception($this->path . " didn't arrive intact");
        }
        if(is_file($this->target)){
            @unlink($this->target);
        }
        if(!@rename($this->part, $this->target)){
            @unlink($this->part);
            throw new communicator2_exception("Couldn't put " . $this->path . " in place");
        }
        if($this->mtime > 0){
            @touch($this->target, $this->mtime);
        }
        $this->files++;
        $this->bytes += $this->size;
    }

    public function finish(array $end):mixed{
        if($this->file !== null){
            $this->abort();
            throw new communicator2_exception("The stream ended part of the way through " . $this->path);
        }
        if(isset($end['files']) && $end['files'] !== $this->files){
            throw new communicator2_exception("Got " . $this->files . " files, the sender sent " . $end['files']);
        }
        return ['files' => $this->files, 'dirs' => $this->dirs, 'bytes' => $this->bytes];
    }

    public function abort():void{
        if($this->file !== null){
            @fclose($this->file);
            @unlink($this->part);
            $this->file = null;
        }
    }

    private function fullPath(mixed $relative):string{
        if(!communicator2_files::validPath($relative)){
            throw new communicator2_exception("Refused the path " . (is_string($relative) ? $relative : "(not text)") . ": not a usable relative path");
        }
        return $this->base . DIRECTORY_SEPARATOR . str_replace("/", DIRECTORY_SEPARATOR, $relative);
    }
}

/**
 * Seals and opens the frames of one encrypted connection. Each direction has its own key and its own count of frames,
 * which is the nonce, so a frame that is replayed, dropped or reordered fails to open.
 */
final class communicator2_cipher{
    private int $sent = 0;
    private int $received = 0;

    private function __construct(private string $sendKey, private string $receiveKey){}

    /**
     * Works out the two keys from the X25519 exchange and the shared key from the password, so neither alone is enough:
     * someone who later learns the password still can't read a recording of the connection.
     *
     * @param string $role "client" or "server".
     * @param string $ownKeypair This side's throwaway sodium_crypto_kx_keypair().
     * @param string $theirPublic The other side's public key from HELLO.
     */
    public static function create(string $role, string $ownKeypair, string $theirPublic, string $sharedKey, string $clientNonce, string $serverNonce):self{
        try{
            [$receive, $send] = $role === "client"
                ? sodium_crypto_kx_client_session_keys($ownKeypair, $theirPublic)
                : sodium_crypto_kx_server_session_keys($ownKeypair, $theirPublic);
        }
        catch(Throwable $e){
            throw new communicator2_exception("the other side's encryption key isn't usable");
        }
        $salt = $clientNonce . $serverNonce;
        [$sendLabel, $receiveLabel] = $role === "client" ? ["cm2 c2s", "cm2 s2c"] : ["cm2 s2c", "cm2 c2s"];
        return new self(
            hash_hkdf('sha256', $send . $sharedKey, 32, $sendLabel, $salt),
            hash_hkdf('sha256', $receive . $sharedKey, 32, $receiveLabel, $salt)
        );
    }

    /** @param string $frame A whole frame from communicator2_frame::frame(). */
    public function seal(string $frame):string{
        $header = substr($frame, 0, communicator2_frame::HEADER_BYTES);
        return $header . sodium_crypto_aead_chacha20poly1305_ietf_encrypt(substr($frame, communicator2_frame::HEADER_BYTES), $header, pack('x4J', $this->sent++), $this->sendKey);
    }

    /** @return string The metadata and body of a sealed frame. */
    public function open(string $header, string $sealed):string{
        $plain = sodium_crypto_aead_chacha20poly1305_ietf_decrypt($sealed, $header, pack('x4J', $this->received++), $this->receiveKey);
        if($plain === false){
            throw new communicator2_exception("a frame failed to decrypt (damaged, changed on the way, or out of order)");
        }
        return $plain;
    }
}

/**
 * One connection to a communicator2 server. Blocking: one request at a time (except pingPipelined()).
 * Methods throw communicator2_exception (or communicator2_closed) when something goes wrong.
 */
final class communicator2_connection{
    /** @var resource */
    private $sock;
    private int $nextId = 1;
    private int $maxFrame = communicator2_frame::MAX_FRAME;
    public string $serverName = "";
    /** Whether this is a persistent connection kept from an earlier page (no handshake was needed). */
    public bool $reused = false;
    /** Bytes of the reply to the last request read so far; 0 means the server can't have answered it. */
    public int $replyBytes = 0;
    /** Whether the frames after the handshake are encrypted. */
    public bool $encrypted = false;
    /**
     * The servers this connection's requests pass through on their way here, sent with each request so a call that
     * would come back to one of them (and wait for ever) is refused. communicator2 sets it; see communicator2_server::chain().
     */
    public array $via = [];
    private float $readTimeout = 120.0;
    private ?communicator2_cipher $cipher = null;

    /**
     * @param string $key The 32-byte key, communicator2_frame::key($password).
     * @param bool $persistent Keep the connection open after this PHP request ends (for web pages under Apache or php-fpm),
     *                         and use one kept from an earlier request if there is one. Persistent connections aren't encrypted,
     *                         as the next page couldn't carry on where this one's encryption left off.
     * @param bool $encrypt Ask for encryption, if this PHP has the sodium extension. The server decides: it doesn't encrypt connections
     *                      from its own PC unless its encryptLocal setting says to, and it may refuse connections that aren't encrypted.
     * @param float|null $answerTimeout How long to wait for answers, the handshake's included (see setTimeout()).
     */
    public function __construct(private string $host, private int $port, private string $key, private string $name, private bool $persistent=false, private float $timeout=5.0, private bool $encrypt=true, ?float $answerTimeout=null){
        $this->readTimeout = $answerTimeout ?? 120.0;
        $this->open();
    }

    private function open(bool $allowReuse=true):void{
        $flags = STREAM_CLIENT_CONNECT | ($this->persistent ? STREAM_CLIENT_PERSISTENT : 0);
        $context = stream_context_create(['socket' => ['tcp_nodelay' => true]]);
        $sock = @stream_socket_client("tcp://" . $this->host . ":" . $this->port, $errno, $errstr, $this->timeout, $flags, $context);
        if($sock === false){
            throw new communicator2_closed("Couldn't connect to " . $this->host . ":" . $this->port . ": " . $errstr);
        }
        $this->sock = $sock;
        $this->setTimeout($this->readTimeout);

        // ftell() counts bytes written: a persistent connection kept from an earlier page has written at least the handshake.
        if($this->persistent && ftell($sock) > 0){
            if(!$allowReuse){
                @fclose($sock);
                throw new communicator2_closed("Couldn't get a new connection to " . $this->host . ":" . $this->port);
            }
            if($this->isIdle()){
                $this->reused = true;
                $this->nextId = 1 + 2 * random_int(1, 1000000); // The server doesn't mind ids being reused once a request is finished.
                return;
            }
            // Something is waiting to be read on a connection that should be quiet (half an answer to a page that was stopped),
            // or the server closed it: start again.
            @fclose($sock);
            $this->open(false);
            return;
        }

        communicator2_frame::tuneSocket($sock);
        $this->handshake();
    }

    private function handshake():void{
        $myNonce = random_bytes(32);
        $keypair = $this->encrypt && !$this->persistent && communicator2_frame::canEncrypt() ? sodium_crypto_kx_keypair() : null;
        $hello = [
            'proto' => communicator2_frame::VERSION,
            'name' => $this->name,
            'maxFrame' => communicator2_frame::MAX_FRAME,
            'nonce' => bin2hex($myNonce),
        ];
        if($keypair !== null){
            $hello['kx'] = bin2hex(sodium_crypto_kx_publickey($keypair));
        }
        $this->write(communicator2_frame::PREAMBLE . communicator2_frame::frame(communicator2_frame::HELLO, communicator2_frame::FINAL, 0, $hello));

        $hello = $this->expect(communicator2_frame::HELLO);
        $theirNonce = @hex2bin((string) ($hello['meta']['nonce'] ?? ""));
        if(!is_string($theirNonce) || strlen($theirNonce) !== 32){
            throw new communicator2_exception("The server sent a HELLO without a proper nonce");
        }
        $this->serverName = (string) ($hello['meta']['name'] ?? "");
        // Frames sent to the server are kept within the limit it gave.
        $this->maxFrame = min(communicator2_frame::MAX_FRAME, max(65536, (int) ($hello['meta']['maxFrame'] ?? communicator2_frame::MAX_FRAME)));

        // The server answers with its own public key if it's going to encrypt.
        $kx = "";
        $theirPublic = null;
        if(isset($hello['meta']['kx'])){
            $theirPublic = @hex2bin((string) $hello['meta']['kx']);
            if($keypair === null || !is_string($theirPublic) || strlen($theirPublic) !== SODIUM_CRYPTO_KX_PUBLICKEYBYTES){
                throw new communicator2_exception("The server sent an encryption key that wasn't asked for or isn't usable");
            }
            $kx = sodium_crypto_kx_publickey($keypair) . $theirPublic;
        }

        $this->write(communicator2_frame::frame(communicator2_frame::AUTH, communicator2_frame::FINAL, 0, ['proof' => bin2hex(communicator2_frame::proof($this->key, 'client', $myNonce, $theirNonce, $kx))]));

        $auth = $this->expect(communicator2_frame::AUTH);
        $theirProof = @hex2bin((string) ($auth['meta']['proof'] ?? ""));
        if(!is_string($theirProof) || !hash_equals(communicator2_frame::proof($this->key, 'server', $theirNonce, $myNonce, $kx), $theirProof)){
            throw new communicator2_exception("The server couldn't prove it knows the password");
        }

        if($theirPublic !== null){
            $this->cipher = communicator2_cipher::create("client", $keypair, $theirPublic, $this->key, $myNonce, $theirNonce);
            $this->encrypted = true;
        }
    }

    /** True if nothing is waiting to be read, as it should be between requests. False if there is, or the server closed the connection. */
    public function isIdle():bool{
        $read = [$this->sock];
        $write = null;
        $except = null;
        return @stream_select($read, $write, $except, 0) === 0;
    }

    private function newId():int{
        $id = $this->nextId;
        $this->nextId = $this->nextId >= 2147483645 ? 1 : $this->nextId + 2;
        return $id;
    }

    /**
     * How long to wait for an answer (more precisely, for each part of one) before giving up with communicator2_timeout.
     *
     * @param float|null $seconds 0 for no limit, null for the default of 120.
     */
    public function setTimeout(?float $seconds):void{
        $this->readTimeout = $seconds ?? 120.0;
        $wait = $this->readTimeout > 0 ? $this->readTimeout : 315360000.0;
        if(is_resource($this->sock)){
            stream_set_timeout($this->sock, (int) $wait, (int) (fmod($wait, 1) * 1000000));
        }
    }

    /** Sends a whole frame, sealed if the connection is encrypted. */
    private function send(string $frame):void{
        $this->write($this->cipher === null ? $frame : $this->cipher->seal($frame));
    }

    /** Sends a request (split across frames if it's big), with the via list. */
    private function sendRequest(int $id, int $flags, array $meta):void{
        $this->write($this->requestBytes($id, $flags, $meta));
    }

    /** A request's frames, sealed if the connection is encrypted, ready to write. Sealing counts frames, so write them in the order they're made. */
    private function requestBytes(int $id, int $flags, array $meta):string{
        if($this->via !== []){
            $meta['via'] = $this->via;
        }
        $sealed = [];
        foreach(communicator2_frame::frames(communicator2_frame::REQUEST, $flags, $id, $meta, "", $this->maxFrame) as $frame){
            $sealed[] = $this->cipher === null ? $frame : $this->cipher->seal($frame);
        }
        return implode("", $sealed);
    }

    private function write(string $data):void{
        $length = strlen($data);
        for($written = 0; $written < $length; ){
            $n = @fwrite($this->sock, $written === 0 ? $data : substr($data, $written));
            if($n === false || $n === 0){
                throw new communicator2_closed("The connection was closed while sending");
            }
            $written += $n;
        }
    }

    private function readExact(int $length):string{
        $parts = [];
        for($got = 0; $got < $length; ){
            $chunk = fread($this->sock, $length - $got);
            if($chunk === false || $chunk === ""){
                if(stream_get_meta_data($this->sock)['timed_out']){
                    throw new communicator2_timeout("No answer within " . $this->readTimeout . " seconds (it may still be running on that PC)");
                }
                throw new communicator2_closed("The server closed the connection");
            }
            $parts[] = $chunk;
            $got += strlen($chunk);
            $this->replyBytes += strlen($chunk);
        }
        return implode("", $parts);
    }

    /**
     * Reads one message: one frame, or several joined when its metadata was split across them.
     *
     * @return array{type:int, flags:int, id:int, meta:array, body:string}
     */
    public function readFrame():array{
        $parts = [];
        $size = 0;
        while(true){
            $headerBytes = $this->readExact(communicator2_frame::HEADER_BYTES);
            $header = communicator2_frame::header($headerBytes);
            if($this->cipher !== null){
                $plain = $this->cipher->open($headerBytes, $this->readExact($header['meta'] + $header['body'] + communicator2_frame::SEAL_BYTES));
                $metaJson = substr($plain, 0, $header['meta']);
                $body = $header['body'] > 0 ? substr($plain, $header['meta']) : "";
            }
            else{
                $metaJson = $header['meta'] > 0 ? $this->readExact($header['meta']) : "";
                $body = $header['body'] > 0 ? $this->readExact($header['body']) : "";
            }
            if($parts !== [] && ($header['type'] !== $first['type'] || $header['id'] !== $first['id'])){
                throw new communicator2_exception("A split message was interrupted by another one");
            }
            $first ??= $header;
            $parts[] = $metaJson;
            $size += strlen($metaJson);
            if($size > communicator2_frame::LARGEST_MESSAGE){
                throw new communicator2_exception("The server sent a message bigger than " . communicator2_frame::bytes(communicator2_frame::LARGEST_MESSAGE));
            }
            if(!($header['flags'] & communicator2_frame::CONTINUED)){
                break;
            }
        }
        $meta = communicator2_frame::meta(count($parts) === 1 ? $parts[0] : implode("", $parts));
        return ['type' => $header['type'], 'flags' => $header['flags'], 'id' => $header['id'], 'meta' => $meta, 'body' => $body];
    }

    private function expect(int $type):array{
        $frame = $this->readFrame();
        if($frame['type'] === communicator2_frame::GOODBYE){
            throw new communicator2_closed("The server closed the connection: " . ($frame['meta']['error'] ?? "no reason given"));
        }
        if($frame['type'] !== $type){
            throw new communicator2_exception(sprintf("Expected a frame of type %02x, got %02x", $type, $frame['type']));
        }
        return $frame;
    }

    private function finalResponse(int $id):array{
        do{
            $frame = $this->expect(communicator2_frame::RESPONSE);
        } while($frame['id'] !== $id || !($frame['flags'] & communicator2_frame::FINAL));
        return $frame['meta'];
    }

    /** Sends a request and returns the metadata of its final response, as it is (ok, result or error, and anything else). */
    public function request(string $call, array $meta=[]):array{
        $id = $this->newId();
        $this->replyBytes = 0;
        $this->sendRequest($id, communicator2_frame::FINAL, ['call' => $call] + $meta);
        return $this->finalResponse($id);
    }

    /**
     * Runs a call on the server and returns what it returned. Throws communicator2_exception with the server's error if it failed.
     *
     * @param array $args The call's arguments: a list for positional ones, or names => values for named ones.
     */
    public function call(string $call, array $args=[]):mixed{
        $response = $this->request($call, ['args' => $args]);
        if(empty($response['ok'])){
            throw new communicator2_exception((string) ($response['error'] ?? "the call failed without saying why"));
        }
        return $response['result'] ?? null;
    }

    /**
     * Sends several calls at once, without waiting for any answers. Read the answers with collectCalls().
     * Much faster than calling one after another: the network round trip is paid once rather than once per call.
     * A call that is too big or can't be turned into JSON throws before anything is sent.
     *
     * @param array $calls Any keys => [call, args] (args optional).
     * @return array The same keys => request ids, for collectCalls().
     */
    public function sendCalls(array $calls):array{
        $ids = [];
        $bytes = [];
        foreach($calls as $key => $call){
            $id = $this->newId();
            $ids[$key] = $id;
            $bytes[] = $this->requestBytes($id, communicator2_frame::FINAL, ['call' => $call[0], 'args' => $call[1] ?? []]);
        }
        $this->replyBytes = 0;
        $this->write(implode("", $bytes));
        return $ids;
    }

    /**
     * Reads the answers to calls sent with sendCalls(), in whatever order they come.
     * Throws if the connection fails part of the way through, with the answers that did arrive already in $responses.
     *
     * @param array $ids What sendCalls() returned.
     * @param array|null $responses Filled in as answers arrive: the same keys => each final response (['ok', 'result'] or ['ok' => false, 'error']).
     * @return array Every response, in the order of $ids.
     */
    public function collectCalls(array $ids, ?array &$responses=null):array{
        $responses = [];
        $keys = array_flip($ids);
        while(count($responses) < count($ids)){
            $frame = $this->expect(communicator2_frame::RESPONSE);
            $key = $keys[$frame['id']] ?? null;
            if($key === null){
                throw new communicator2_exception("An answer arrived for a request that wasn't sent");
            }
            if(!($frame['flags'] & communicator2_frame::FINAL)){
                throw new communicator2_exception("A call sent with others answered with a stream of files, which needs a request of its own");
            }
            $responses[$key] = $frame['meta'];
        }
        return array_replace(array_fill_keys(array_keys($ids), null), $responses);
    }

    /**
     * Runs several calls at once (see sendCalls()) and returns their results.
     *
     * @param array $calls Any keys => [call, args].
     * @return array The same keys => each final response (['ok' => true, 'result'] or ['ok' => false, 'error']). A failed call doesn't stop the others.
     */
    public function callMany(array $calls):array{
        return $this->collectCalls($this->sendCalls($calls));
    }

    /** @return list<float> Milliseconds for each request, one after another. */
    public function ping(int $count):array{
        $times = [];
        for($i = 0; $i < $count; $i++){
            $start = hrtime(true);
            $this->request("ping");
            $times[] = (hrtime(true) - $start) / 1e6;
        }
        return $times;
    }

    /** Sends $count pings without waiting, then reads every answer. @return float Milliseconds for all of them. */
    public function pingPipelined(int $count):float{
        $start = hrtime(true);
        $frames = [];
        for($i = 0; $i < $count; $i++){
            $frame = communicator2_frame::frame(communicator2_frame::REQUEST, communicator2_frame::FINAL, $this->newId(), ['call' => "ping"]);
            $frames[] = $this->cipher === null ? $frame : $this->cipher->seal($frame);
        }
        $this->write(implode("", $frames));
        for($i = 0; $i < $count; $i++){
            $this->expect(communicator2_frame::RESPONSE);
        }
        return (hrtime(true) - $start) / 1e6;
    }

    /** The files in the server's files folder: list of ['name', 'size']. */
    public function listFiles():array{
        $response = $this->request("files.list");
        if(empty($response['ok'])){
            throw new communicator2_exception((string) ($response['error'] ?? "files.list failed"));
        }
        return $response['files'] ?? [];
    }

    /**
     * Uploads a file into the server's files folder as DATA frames.
     *
     * @param callable|null $progress Called as $progress(int $done, int $total) after each frame.
     * @return array ['ok' => true, 'size', 'xxh128'] or ['ok' => false, 'error'].
     */
    public function put(string $localFile, string $remoteName, ?callable $progress=null, bool $overwrite=true):array{
        $size = @filesize($localFile);
        $file = @fopen($localFile, "rb");
        if($size === false || $file === false){
            throw new communicator2_exception("Couldn't open " . $localFile);
        }
        $id = $this->newId();
        $this->replyBytes = 0;
        $this->sendRequest($id, 0, ['call' => "files.put", 'name' => $remoteName, 'size' => $size, 'overwrite' => $overwrite]);

        $hash = hash_init('xxh128');
        $pieceBytes = $this->maxFrame - communicator2_frame::DATA_META_ROOM;
        $sent = 0;
        try{
            do{
                $length = min($pieceBytes, $size - $sent);
                $data = $length > 0 ? fread($file, $length) : "";
                if(!is_string($data) || strlen($data) !== $length){
                    throw new communicator2_exception("Couldn't read " . $localFile);
                }
                hash_update($hash, $data);
                $sent += $length;
                $final = $sent >= $size;
                $this->send(communicator2_frame::frame(communicator2_frame::DATA, $final ? communicator2_frame::FINAL : 0, $id, $final ? ['xxh128' => hash_final($hash)] : null, $data));
                if($progress !== null){
                    $progress($sent, $size);
                }
                // The server answers straight away if it can't take the file, so there's no point sending the rest.
                // The connection can't be used after that (the rest of the request is unfinished), so it's closed.
                if(!$final && !$this->isIdle()){
                    $early = $this->expect(communicator2_frame::RESPONSE);
                    $this->close();
                    return ['ok' => false, 'error' => (string) ($early['meta']['error'] ?? "the server stopped the upload")];
                }
            } while(!$final);
        }
        finally{
            fclose($file);
        }

        return $this->finalResponse($id);
    }

    /**
     * Downloads a file from the server's files folder. It's written to $localFile.cm2part first, and renamed once its size and hash have been checked.
     *
     * @param callable|null $progress Called as $progress(int $done, int $total) after each frame.
     * @return array ['ok' => true, 'size', 'xxh128'] or ['ok' => false, 'error'].
     */
    public function get(string $remoteName, string $localFile, ?callable $progress=null):array{
        $id = $this->newId();
        $this->replyBytes = 0;
        $this->sendRequest($id, communicator2_frame::FINAL, ['call' => "files.get", 'name' => $remoteName]);

        $first = $this->expect(communicator2_frame::RESPONSE);
        if($first['flags'] & communicator2_frame::FINAL){
            return $first['meta']; // It failed, the metadata says why.
        }
        $size = (int) ($first['meta']['size'] ?? 0);
        $partFile = $localFile . ".cm2part";
        $file = @fopen($partFile, "wb");
        if($file === false){
            throw new communicator2_exception("Couldn't create " . $partFile);
        }

        $hash = hash_init('xxh128');
        $received = 0;
        $expected = "";
        try{
            while(true){
                $frame = $this->readFrame();
                if($frame['type'] === communicator2_frame::RESPONSE && ($frame['flags'] & communicator2_frame::FINAL)){
                    throw new communicator2_exception("The server stopped the download: " . ($frame['meta']['error'] ?? "no reason given"));
                }
                if($frame['type'] !== communicator2_frame::DATA || $frame['id'] !== $id){
                    throw new communicator2_exception(sprintf("Unexpected frame of type %02x during a download", $frame['type']));
                }
                if(fwrite($file, $frame['body']) !== strlen($frame['body'])){
                    throw new communicator2_exception("Couldn't write to " . $partFile);
                }
                hash_update($hash, $frame['body']);
                $received += strlen($frame['body']);
                if($progress !== null){
                    $progress($received, $size);
                }
                if($frame['flags'] & communicator2_frame::FINAL){
                    $expected = (string) ($frame['meta']['xxh128'] ?? "");
                    break;
                }
            }
        }
        catch(Throwable $e){
            fclose($file);
            @unlink($partFile);
            throw $e;
        }
        fclose($file);

        $actual = hash_final($hash);
        if($received !== $size || !hash_equals($expected, $actual)){
            @unlink($partFile);
            return ['ok' => false, 'error' => "The file didn't arrive intact (" . $received . " of " . $size . " bytes, hash " . $actual . ", expected " . $expected . ")"];
        }
        if(is_file($localFile)){
            @unlink($localFile);
        }
        if(!rename($partFile, $localFile)){
            throw new communicator2_exception("Couldn't rename " . $partFile . " to " . $localFile);
        }
        return ['ok' => true, 'size' => $received, 'xxh128' => $actual];
    }

    /**
     * Sends a stream of files to a call that receives them: a package's handler marked 'receives', or files.putFolder.
     * If the source fails part of the way through (a file can't be read), the other side is told to throw away what it got,
     * the connection stays usable, and the error is thrown here.
     *
     * @param iterable $source Pieces, from communicator2_files::read() or another connection's streamFiles() (to relay between PCs).
     * @param callable|null $progress Called as $progress(int $bytesSent, ?string $path) after each piece.
     * @return array The final response: ['ok' => true, 'result'] or ['ok' => false, 'error'].
     */
    public function sendFiles(string $call, array $args, iterable $source, ?callable $progress=null):array{
        $id = $this->newId();
        $this->replyBytes = 0;
        $this->sendRequest($id, 0, ['call' => $call, 'args' => $args]);
        $bytes = 0;
        try{
            foreach($source as $piece){
                $body = (string) ($piece['body'] ?? "");
                $meta = $piece['meta'] ?? null;
                $this->send(communicator2_frame::frame(communicator2_frame::DATA, 0, $id, is_array($meta) && $meta !== [] ? $meta : null, $body));
                $bytes += strlen($body);
                if($progress !== null){
                    $progress($bytes, is_array($meta) ? ($meta['path'] ?? null) : null);
                }
                // The other side answers straight away if it can't take the files, so there's no point sending the rest.
                if(!$this->isIdle()){
                    $early = $this->expect(communicator2_frame::RESPONSE);
                    $this->close();
                    return $early['meta'] + ['ok' => false];
                }
            }
            $end = $source instanceof Generator ? $source->getReturn() : null;
        }
        catch(communicator2_closed $e){
            throw $e;
        }
        catch(Throwable $e){
            // Tell the other side to throw away what it got, so the connection can carry on.
            $this->send(communicator2_frame::frame(communicator2_frame::DATA, communicator2_frame::FINAL, $id, ['error' => $e->getMessage()]));
            $this->finalResponse($id);
            throw $e;
        }
        $this->send(communicator2_frame::frame(communicator2_frame::DATA, communicator2_frame::FINAL, $id, is_array($end) ? $end : ['bytes' => $bytes]));
        return $this->finalResponse($id);
    }

    /**
     * Asks for a stream of files from a call that sends them (a package's handler that returns communicator2_files::read(...),
     * or files.getFolder), and yields its pieces as they arrive. Throws if the call fails or the sender stops part of the way through.
     * Pass it to receiveFiles() to write the files, or to another connection's sendFiles() to relay them.
     * Read it to the end: a stream left part of the way through leaves the connection unusable (close it).
     *
     * @return Generator Yields ['meta' => ?array, 'body' => string], returns the sender's summary.
     */
    public function streamFiles(string $call, array $args=[]):Generator{
        $id = $this->newId();
        $this->replyBytes = 0;
        $this->sendRequest($id, communicator2_frame::FINAL, ['call' => $call, 'args' => $args]);
        $first = $this->expect(communicator2_frame::RESPONSE);
        if($first['flags'] & communicator2_frame::FINAL){
            throw new communicator2_exception((string) ($first['meta']['error'] ?? $call . " didn't send a stream of files"));
        }
        while(true){
            $frame = $this->readFrame();
            if($frame['type'] === communicator2_frame::RESPONSE && ($frame['flags'] & communicator2_frame::FINAL)){
                throw new communicator2_exception((string) ($frame['meta']['error'] ?? "the sender stopped"));
            }
            if($frame['type'] !== communicator2_frame::DATA || $frame['id'] !== $id){
                throw new communicator2_exception(sprintf("Unexpected frame of type %02x in a stream of files", $frame['type']));
            }
            if($frame['flags'] & communicator2_frame::FINAL){
                if(isset($frame['meta']['error'])){
                    throw new communicator2_exception("The sender stopped: " . $frame['meta']['error']);
                }
                return $frame['meta'];
            }
            yield ['meta' => $frame['meta'] === [] ? null : $frame['meta'], 'body' => $frame['body']];
        }
    }

    /**
     * Receives a stream of files into a sink, such as new communicator2_folder_writer($folder).
     * If anything goes wrong, the sink is told to clean up, the connection is closed, and the error is thrown.
     *
     * @param callable|null $progress Called as $progress(int $bytesReceived, ?string $path) after each piece.
     * @return mixed What the sink's finish() returned (for a folder writer: ['files', 'dirs', 'bytes']).
     */
    public function receiveFiles(string $call, array $args, communicator2_sink $sink, ?callable $progress=null):mixed{
        $stream = $this->streamFiles($call, $args);
        $bytes = 0;
        try{
            foreach($stream as $piece){
                $sink->write($piece['meta'], $piece['body']);
                $bytes += strlen($piece['body']);
                if($progress !== null){
                    $progress($bytes, $piece['meta']['path'] ?? null);
                }
            }
            return $sink->finish($stream->getReturn() ?? []);
        }
        catch(Throwable $e){
            $sink->abort();
            $this->close();
            throw $e;
        }
    }

    /** Closes the connection, a persistent one too. */
    public function close():void{
        if(is_resource($this->sock)){
            $goodbye = communicator2_frame::frame(communicator2_frame::GOODBYE, communicator2_frame::FINAL, 0);
            @fwrite($this->sock, $this->cipher === null ? $goodbye : $this->cipher->seal($goodbye));
            @fclose($this->sock);
        }
    }
}
