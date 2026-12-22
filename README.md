# communicator2
Talks to `communicator2_server` on this PC and other PCs (nodes), using Communicator 2:
- binary frames instead of base64 and JSON
- connections that stay open between requests
- the password is checked both ways without being sent
- connections between PCs are encrypted (with the sodium extension)
- files and whole folders are sent as raw 2 MB pieces with an xxh128 check on each file

It runs next to the old communicator packages and doesn't change them. Its server uses port 8090.

# Commands
Each command takes an address, with the port if it isn't this PC's server port (8090 by default): `192.168.1.22` or `192.168.1.22:8090`. Add `-p` to type the other PC's password, if it doesn't use the same password as this one.
- **communicator2 password**: Sets this PC's password. Only a key worked out from it is saved, not the password itself.
- **communicator2 ping [ip]**: Times requests one after another, and sent without waiting. An optional count can follow the address.
- **communicator2 put [ip] [local file] [name there]**: Uploads a file into the other PC's `communicator2_server` files folder.
- **communicator2 get [ip] [name there] [local file]**: Downloads a file from it.
- **communicator2 putfolder [ip] [local folder] [name there]**: Uploads a folder, with everything in it, into that files folder.
- **communicator2 getfolder [ip] [name there] [local folder]**: Downloads a folder from it.
- **communicator2 list [ip]**: Lists that folder.
- **communicator2 call [ip] [call] [arguments]**: Runs a call. The arguments are a JSON list or object, or else everything after the call name is sent as one piece of text. For example:
  - `communicator2 call 192.168.1.22 server.info`
  - `communicator2 call 127.0.0.1 deebee.get ["default","key"]`
  - `communicator2 call 192.168.1.22 cli.command pkgmgr list`

# Settings
- **name**: What this PC calls itself to others. Defaults to the computer's name.
- **key**: Worked out from the password, as hex. Treat it like a password: anyone with it can connect.
- **encryption**: Whether to ask for encryption. Default true. The other PC's server decides: by default it encrypts connections from other PCs, but not from itself (see communicator2_server's `encryption` and `encryptLocal` settings).

# Encryption
Encryption needs the sodium extension, which comes with PHP. On start-up the package turns it on if it isn't already (PHP-CLI needs a restart after that).

When both PCs have it, the connection is encrypted with ChaCha20-Poly1305, using keys that are new for every connection. A changed, replayed or reordered frame is detected and the connection closed. Someone who later learns the password still can't read a recording of an earlier connection.

`communicator2 ping` says whether the connection was encrypted. A handler can check `communicator2_server::context()->encrypted`.

Persistent connections (`persistent: true`, for the website) aren't encrypted, because the next page couldn't carry on where this page's encryption left off. That's fine for the website talking to its own PC, which isn't encrypted by default anyway. A server whose `encryption` setting is `required` turns them away.

# Using it from other packages
The `communicator2::` functions never throw. When something goes wrong they log a warning and return null, and put the reason in `$error` if you pass one.

- **Address:** defaults to this PC.
- **Port:** defaults to this PC's `communicator2_server` port, or 8090 if the server package isn't installed.
- **Key:** defaults to this PC's own. Pass `$key` for a PC with a different password, as 32 bytes or 64 hex characters. `communicator2::keyFromPassword()` makes one, or copy the hex from that PC's `key` setting.

```php
// Runs deebee.get on this PC. The connection is kept open and reused by later calls to the same address.
$coins = communicator2::call("deebee.get", ["default", "users/tom/coins"]);

// On another PC, telling a failure apart from a call that returns null.
$coins = communicator2::call("deebee.get", ["default", "users/tom/coins"], "192.168.1.22", error: $error);
if($error !== null){
    // $error says why
}

// Arguments can be named too.
communicator2::call("deebee.set", ['bee' => "default", 'key' => "users/tom/coins", 'value' => 10], "192.168.1.22");

// A PC with a different password: keep its key, not its password.
$key = communicator2::keyFromPassword("its password");
communicator2::call("server.info", [], "192.168.1.30", 8090, $key);

// Files and timing. Each returns null if it failed.
communicator2::upload("backups/world.7z", "world.7z", "192.168.1.22");       // ['size', 'xxh128']
communicator2::download("world.7z", "restore/world.7z", "192.168.1.22");     // ['size', 'xxh128']
communicator2::listFiles("192.168.1.22");                                     // list of ['name', 'size'] (and 'folder' => true)
communicator2::uploadFolder("servers/001", "001", "192.168.1.22");            // ['files', 'dirs', 'bytes']
communicator2::downloadFolder("001", "restore/001", "192.168.1.22");          // ['files', 'dirs', 'bytes']
communicator2::ping("192.168.1.22");                                          // milliseconds for one request

// Like v1's runcommand and runfunction. By default the server only allows these from its own PC, and cli.eval is turned off
// (see communicator2_server's disabledCalls and localOnlyCalls settings).
communicator2::runCommand("mcservers server 001 start");                      // whether it worked
communicator2::runCommand("pkgmgr list", true);                               // what it printed
communicator2::runFunction("mcservers::serverDir('001')");                    // what the code returned
```

When code running inside this PC's `communicator2_server` (a handler or task) calls this PC's own server, `call()` runs the call directly instead of connecting, as v1 did. A connection would wait for itself, because the server can't answer until that code has finished. `connect()`, `upload()`, `download()` and `listFiles()` to its own server can't work from inside it, so they return null straight away with the reason.

If a kept connection turns out to be closed (the other PC restarted, say), `call()` connects again and sends the call once more. It only does that when no part of the answer had arrived, so a call never runs twice.

## Many calls at once
`callMany()` runs many calls together and returns all their results:
- Calls to the same PC go down one connection without waiting for each answer.
- Calls to different PCs are all sent before any answers are read, so the PCs work on them at the same time.

So it takes about as long as the slowest PC needs for its calls, rather than one network round trip per call. Over loopback, 1,000 calls took 9 ms this way against 55 ms one after another. Between two PCs, where each round trip is about 0.4 ms, the difference is much bigger.

```php
$results = communicator2::callMany([
    'coins' => ["deebee.get", ["default", "users/tom/coins"]],
    'level' => ["deebee.get", ["default", "users/tom/level"]],
    'node1' => ["mcservers.getStats", ["001"], "192.168.1.22"],
    'node2' => ["mcservers.getStats", ["002"], "192.168.1.30", 8090, $node2Key],
], $errors);
// $results['coins'], $results['node1'], ... and $errors['node2'] is null or why it failed
```

How the calls and results work:
- **Each call:** `[call, args, ip, port, key]`, where everything after the call is optional and has the same defaults as `call()`.
- **Results:** they keep the keys and order of the calls. A call that failed gives null, with the reason under the same key in `$errors`. One call failing doesn't stop the others.
- **Timeout:** `timeout:` applies to each PC's answers.

On one PC, the calls still run one after another, because the server answers one at a time. The saving is the waiting between them. Calls to this PC's own server from inside it run directly, and calls that would come back to a waiting server are refused, both as with `call()`.

With a connection from `connect()`, `$conn->callMany($calls)` does the same on that one connection. Or `$conn->sendCalls($calls)` then `$conn->collectCalls($ids)` does it in two steps, so other work can happen in between.

## Timeouts
`call()`, `runCommand()` and `runFunction()` wait up to 120 seconds for an answer. Pass `timeout:` to change that, or `0` for no limit:

```php
communicator2::call("mcservers.updateServer", ["001"], "192.168.1.22", timeout: 0, error: $error);
```

A call that runs out of time fails with an error saying so, and isn't tried again, because it may still be running on the other PC.

## What can be sent
Arguments and results can be anything JSON can hold, plus binary strings:
- Strings, ints, floats (`1.0` stays a float), bools, null, and arrays of these, nested to any depth.
- **Binary strings** (anything that isn't valid UTF-8, such as `random_bytes()` or file contents) are sent base64-encoded and turned back into strings automatically. Text isn't affected.
- Up to 256 MB in all. A request or result too big for one 2 MB frame is split across several automatically. For anything bigger, send files as a stream (below).
- Objects arrive as arrays.
- These can't be sent: `INF` and `NAN`, resources (open files and sockets), and binary strings used as array keys. Trying gives an error saying which.

## Calls that would come back
Each server answers one call at a time. So if a handler on PC A calls PC B, and B's handler then calls A, A can't answer: it's still waiting for B, and both would wait until the timeout.

To stop that, calls made from inside a server carry the list of servers they've passed through. Before connecting, a call that would come back to one of them fails at once with an error showing the route, such as:

*calling 192.168.1.22:8090 would wait for ever, as that server is waiting for this call (192.168.1.22:8090 → 192.168.1.30:8090 → 192.168.1.22:8090)*

This also catches longer loops, like A → B → C → A. A server is recognised by the addresses it reports for itself, so calls by a hostname or an address it doesn't know it has aren't caught: use plain IP addresses. Calls from a separate process, such as a worker started by a handler, don't count, since that process isn't the server.

# Sending files to and from packages
A package can have handlers that send or receive a stream of files and folders (see communicator2_server's README). The other side uses:

```php
// Sends files and folders from a local folder to a package's receiving handler. $paths picks some (relative), null sends everything.
communicator2::sendFiles("mcservers.moveReceive", ["001"], "servers/001", null, "192.168.1.30");

// Receives files from a package's sending handler into a local folder.
communicator2::receiveFiles("mcservers.moveSend", ["001"], "servers/001", "192.168.1.22");

// Passes them straight from one PC to another, through this one (a move between two other PCs).
// Each piece is sent on as soon as it arrives, so this PC keeps nothing and receives and sends at the same time.
communicator2::relay("mcservers.moveSend", ["001"], "192.168.1.22", "mcservers.moveReceive", ["001"], "192.168.1.30", toKey: $nodeKey);
```

All of these return null if something went wrong (the reason in `$error`), and leave nothing half-written on the receiving side.

## Leaving files out
`communicator2_files::read()`, `sendFiles()` and `uploadFolder()` take an optional `filter`. It's called as `$filter($path, $item)` for every file and folder, where `$path` is relative and uses `/`, and `$item` is an `SplFileInfo`. Return false to leave something out. A folder that's left out isn't looked inside, so nothing in it is sent either.

```php
// A server folder without symbolic links or its lock file, from a package's sending handler:
'moveSend' => fn(string $id) => communicator2_files::read(self::serverDir($id), filter: fn($path, $item) => !$item->isLink() && $path !== ".lock"),

// Everything except the logs folder:
communicator2::sendFiles("mcservers.moveReceive", ["001"], "servers/001", null, "192.168.1.30", filter: fn($path) => $path !== "logs");
```

Without a filter, a symbolic link to a file is sent as a copy of that file, and a symbolic link to a folder as an empty folder, without what it links to.
- **Checks:** every file is checked with xxh128 before it's put in place, and it gets the sender's modified time.
- **Paths:** they must be relative and usable on both Windows and Linux. So no `..`, drive letters, `\`, `:` or reserved names like `CON`, and anything else is refused.
- **Failures part of the way through:** if the sender fails (a file can't be read), the receiver throws away what it got and the connection stays usable.

With a connection from `connect()`, the same things are `$conn->sendFiles($call, $args, $source)`, `$conn->streamFiles($call, $args)` and `$conn->receiveFiles($call, $args, $sink)`. They work like this:
- A source is any list or generator of pieces, such as `communicator2_files::read($folder, $paths)` or another connection's `streamFiles()`.
- A sink is any `communicator2_sink`, such as `new communicator2_folder_writer($folder)`.

For anything these don't cover, `communicator2::connect($ip, $port, $key)` returns a `communicator2_connection` (or null if it couldn't connect). Its methods (`call`, `request`, `put`, `get`, `listFiles`, `ping`) throw `communicator2_exception` instead of returning null. Close it with `$conn->close()` when you're done.

# Using it from the website (or any PHP outside PHP-CLI)
`protocol.php` uses nothing from PHP-CLI, so it can be included as it is. Keep the key in the website's settings rather than the password, so pages don't have to work it out:

```php
require "path/to/packages/communicator2/protocol.php";
$key = hex2bin($websettings['communicator2']['key']); // the same hex as this PC's communicator2 key setting
$conn = new communicator2_connection("127.0.0.1", 8090, $key, "PHP-CLI_Website", persistent: true);
$states = $conn->call("mcservers.getManagerStates");
```

With `persistent: true`, Apache (mod_php) or php-fpm keeps the connection open after the page ends, and the next page in the same worker reuses it without a handshake. If something was left unread on it (a page stopped halfway through a call), or the server closed it, a new one is made.

# The protocol
Every frame is a 16-byte header, then metadata (JSON), then a body (raw bytes). All numbers are big-endian.

| Offset | Size | Field | |
| --- | --- | --- | --- |
| 0 | 1 | type | `01` HELLO, `02` AUTH, `10` REQUEST, `11` RESPONSE, `20` DATA, `3F` GOODBYE |
| 1 | 1 | flags | `01` = final: no more frames for this request ID |
| 2 | 2 | reserved | 0 |
| 4 | 4 | request ID | odd = started by the client, 0 = the connection itself |
| 8 | 4 | meta length | bytes of JSON after the header |
| 12 | 4 | body length | bytes of raw data after the JSON |

Metadata + body are at most 2 MiB. Each side states its limit in HELLO, and checks a header against its own limit before reading the rest.

Two more things apply to any message:
- **Split metadata:** metadata too big for one frame is split across frames of the same type and request ID. All but the last have the CONTINUED flag (`04`) and no body, and the receiver joins them before decoding. A message can be up to 256 MiB.
- **Binary strings:** strings that aren't valid UTF-8 are sent as `{"\u0000cm2bin": base64}`, and the metadata gets `"bin": true`.

Requests made from inside a server carry `"via"`: the list of servers (`{"addrs","port"}`) the call has passed through, for the loop check above.

A connection works like this:
1. The client sends `CM2\0`. A v1 client starts with digits instead, and the server closes the connection.
2. HELLO both ways: `{"proto":2,"name","maxFrame","nonce","kx"}`. `kx` is a throwaway X25519 public key. The client sends one if it wants encryption, and the server answers with its own if it agrees.
3. AUTH both ways: `{"proof"}`, an HMAC-SHA256 of both nonces (and both `kx` keys, when encrypting) with the key. The key is PBKDF2-SHA256 of the password, salt `communicator 2`, 100,000 rounds.
4. When encrypting, every frame after AUTH is sealed. Each direction has its own key: HKDF-SHA256 of the X25519 result plus the password key, salted with both nonces.
   - The header stays readable, and is checked as additional data.
   - The metadata and body are encrypted together with ChaCha20-Poly1305 (IETF), and followed by a 16-byte tag.
   - The nonce is the count of frames sent in that direction.
   - The header's lengths are those before encryption.

Calls:
- `REQUEST {"call","args"}` gets `RESPONSE {"ok":true,"result"}` or `{"ok":false,"error"}`.
- Uploads are a REQUEST that isn't final, then DATA frames. The last one is final and carries `{"xxh128"}`.
- Downloads are a RESPONSE that isn't final, then DATA frames.

Streams of files are a series of DATA frames on one request ID, ending with a final DATA frame carrying the sender's summary `{"files","dirs","bytes"}`. A final frame with `{"error"}` means the sender stopped, and the receiver throws away what it got. Each DATA frame's metadata is one of these:
- `{"dir"}`: makes a folder
- `{"path","size","mtime"}`: starts a file
- none: more of the current file
- `{"xxh128"}`: finishes the current file. A file that fits in one frame has all of its metadata in that frame.

Not done yet:
- progress events and cancelling (polling a status call does the same job for now)
