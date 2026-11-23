"""SFTP's check-file extension spoken raw over `ssh -s sftp` (OpenSSH's sftp has no command for it), for
test_storage_drive_sftp_extensions.sh.

    lib_sftp_check_file.py PATH ALGOS BLOCK -- ssh arguments...

Prints, for check-file-name and then check-file-handle (OPEN for reading, then the extension on its handle), either
"<op> <algorithm> <hex of the hashes>" or "<op> status <code>".
"""
import struct
import subprocess
import sys

path, algos, block = sys.argv[1], sys.argv[2], int(sys.argv[3])
ssh = sys.argv[sys.argv.index("--") + 1:]
p = subprocess.Popen(ssh + ["-s", "sftp"], stdin=subprocess.PIPE, stdout=subprocess.PIPE)


def s(b):
    b = b.encode() if isinstance(b, str) else b
    return struct.pack(">I", len(b)) + b


def send(t, body):
    p.stdin.write(struct.pack(">IB", len(body) + 1, t) + body)
    p.stdin.flush()


def recv():
    n = struct.unpack(">I", p.stdout.read(4))[0]
    d = p.stdout.read(n)
    return d[0], d[1:]


def take_string(d, at):
    n = struct.unpack(">I", d[at:at + 4])[0]
    return d[at + 4:at + 4 + n], at + 4 + n


def answer(op, t, d):
    if t == 201:  # EXTENDED_REPLY: id, "check-file", the algorithm, the hashes
        _, at = take_string(d, 4)
        algo, at = take_string(d, at)
        print(op, algo.decode(), d[at:].hex())
    elif t == 101:  # STATUS
        print(op, "status", struct.unpack(">I", d[4:8])[0])
    else:
        print(op, "type", t)


send(1, struct.pack(">I", 3))  # INIT v3
recv()
send(200, struct.pack(">I", 1) + s("check-file-name") + s(path) + s(algos) + struct.pack(">QQI", 0, 0, block))
answer("name", *recv())
send(3, struct.pack(">I", 2) + s(path) + struct.pack(">II", 1, 0))  # OPEN for reading, no attributes
t, d = recv()
if t == 102:
    handle, _ = take_string(d, 4)
    send(200, struct.pack(">I", 3) + s("check-file-handle") + s(handle) + s(algos) + struct.pack(">QQI", 0, 0, block))
    answer("handle", *recv())
    send(4, struct.pack(">I", 4) + s(handle))  # CLOSE
    recv()
else:
    print("handle", "open", t)
p.stdin.close()
p.wait(timeout=30)
