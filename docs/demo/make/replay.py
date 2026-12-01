"""replay.py WORK RECORDING [RECORDING...]: recordings through one `tangent watch`,
one after the other, their times moved to now. After tangent-eval's
macos/replay.py, which plays one recording at its own times.

  TANGENT=path/to/tangent TANGENT_DEMO_STATUS=1 python3 -I replay.py DATA/tangent/mac RECORDING...

RECORDING is a directory tangent-eval's record.sh wrote (es.ndjson.zst,
net.ndjson, prompts.ndjson). Every ISO time in its lines is moved by one
whole number of seconds, so that it starts when it is played. WORK is then
what a watch's directory is: verdicts.ndjson, alerts.ndjson, reviews.ndjson,
the lake, and, with a tangent built with status.patch, status.json.
WORK/final has the status as it was just before the watch was stopped, and
WORK/snaps the status and the three files as they were every two seconds.
WORK/played.json says when each recording started and ended.

The watch is `tangent init mac --provider anthropic`'s, but for its source,
a socket the recordings are played into, and its reviewer's `data`, an empty
directory, so that it reads no file of the Mac this runs on. The judge and
the reviewer are asked, which costs money. The key is read by tangent itself
(`--keychain`), never by this script. Needs zstd on the PATH.
"""
import json, os, re, shutil, signal, socket, subprocess, sys, tempfile, threading, time
from datetime import datetime, timedelta, timezone

GAP = 45         # seconds between one recording's last line and the next one's first
QUIET = 150      # seconds with nothing new, after the last line, before the run is taken as done
LIMIT = 2400
ISO = re.compile(rb'(20\d\d-\d\d-\d\dT\d\d:\d\d:\d\d)((?:\.\d+)?Z)')


def merged(recording):
    """The recording's lines in time order: (time, line)."""
    other = []
    for name in ("net.ndjson", "prompts.ndjson"):
        try:
            with open(os.path.join(recording, name), "rb") as f:
                other += [(json.loads(line)["time"], line) for line in f if line.strip()]
        except OSError:
            pass
    other.sort()
    es = subprocess.Popen(["zstd", "-dc", os.path.join(recording, "es.ndjson.zst")], stdout=subprocess.PIPE)
    i = 0
    for line in es.stdout:
        at = line.find(b'"time":"')
        if at >= 0 and b'"event"' in line:
            t = line[at + 8:at + 38].decode()
            while i < len(other) and other[i][0] < t:
                yield other[i][1]
                i += 1
        yield line
    for _, line in other[i:]:
        yield line
    if es.wait():
        sys.exit(f"zstd could not read {recording}")


def seconds(stamp):
    return datetime.strptime(stamp.decode(), "%Y-%m-%dT%H:%M:%S").replace(tzinfo=timezone.utc).timestamp()


def first_time(line):
    m = re.search(rb'"time": ?"(20\d\d-\d\d-\d\dT\d\d:\d\d:\d\d)((?:\.\d+)?)Z"', line)
    return (seconds(m.group(1)) + float(b"0" + (m.group(2) or b".0"))) if m else None


def moved(line, by):
    def sub(m):
        t = datetime.fromtimestamp(seconds(m.group(1)) + by, timezone.utc)
        return t.strftime("%Y-%m-%dT%H:%M:%S").encode() + m.group(2)
    return ISO.sub(sub, line)


def play(recordings, sock, state, log):
    for _ in range(900):
        if os.path.exists(sock):
            break
        time.sleep(0.1)
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.connect(sock)
    for n, recording in enumerate(recordings):
        if n:
            time.sleep(GAP)
        first = began = by = None
        count = 0
        for line in merged(recording):
            t = first_time(line)
            if t is not None:
                if first is None:
                    first, began = t, time.time()
                    by = round(began - first)
                    print(f"{os.path.basename(os.path.dirname(recording + '/'))}/{os.path.basename(recording)}: starts {datetime.now().strftime('%H:%M:%S')}", file=log, flush=True)
                    state["starts"].append(began)
                wait = (t - first) - (time.time() - began)
                if wait > 0:
                    time.sleep(wait)
            line = moved(line, by or 0)
            s.sendall(line if line.endswith(b"\n") else line + b"\n")
            count += 1
        print(f"  {count} lines played by {datetime.now().strftime('%H:%M:%S')}", file=log, flush=True)
        state["ends"].append(time.time())
    s.close()
    state["played"] = time.time()


def count(path):
    try:
        with open(path, "rb") as f:
            return sum(1 for _ in f)
    except OSError:
        return 0


def main():
    work, recordings = os.path.abspath(sys.argv[1]), [os.path.abspath(r) for r in sys.argv[2:]]
    tangent = os.environ["TANGENT"]
    if os.path.exists(work) and os.listdir(work):
        sys.exit(f"{work} is not empty")
    os.makedirs(os.path.join(work, "nothing"))
    os.makedirs(os.path.join(work, "snaps"))
    with open(os.path.join(work, "init.log"), "w") as log:
        if subprocess.run([tangent, "init", "mac", "--provider", "anthropic"], cwd=work, stdout=log, stderr=subprocess.STDOUT).returncode:
            sys.exit("tangent init failed")
    sock = os.path.join(tempfile.mkdtemp(prefix="replay-"), "in.sock")
    path = os.path.join(work, "tangent.yaml")
    text = open(path).read()
    for a, b in (("  mac:\n    type: macos\n", f"  mac:\n    type: socket\n    socket_path: {sock}\n"), ("    data: /  ", "    data: nothing  ")):
        if text.count(a) != 1:
            sys.exit(f"tangent.yaml is not as this script knows it: {a!r}")
        text = text.replace(a, b)
    open(path, "w").write(text)

    outs = [os.path.join(work, f) for f in ("verdicts.ndjson", "alerts.ndjson", "reviews.ndjson")]
    state = {"played": None, "starts": [], "ends": []}
    plog = open(os.path.join(work, "play.log"), "w")
    with open(os.path.join(work, "run.log"), "w") as log:
        proc = subprocess.Popen([tangent, "watch", "--config", "tangent.yaml", "--no-notify", "--keychain"], cwd=work, stdout=log, stderr=subprocess.STDOUT)
        threading.Thread(target=play, args=(recordings, sock, state, plog), daemon=True).start()
        started = changed = time.time()
        seen, n = None, 0
        while proc.poll() is None:
            time.sleep(2)
            n += 1
            snap = os.path.join(work, "snaps", f"{n:04d}")
            os.makedirs(snap)
            for f in ("status.json", "verdicts.ndjson", "alerts.ndjson", "reviews.ndjson"):
                try:
                    shutil.copy(os.path.join(work, f), snap)
                except OSError:
                    pass
            open(os.path.join(snap, "at"), "w").write(str(time.time()))
            now = [count(p) for p in outs]
            if now != seen:
                seen, changed = now, time.time()
                print(f"{datetime.now().strftime('%H:%M:%S')} verdicts {now[0]} alerts {now[1]} reviews {now[2]}", file=plog, flush=True)
            quiet = time.time() - max(changed, state["played"] or time.time())
            if (now[2] >= now[1] and quiet > QUIET) or time.time() - started > LIMIT:
                # the last state, before the watch says it has stopped
                final = os.path.join(work, "final")
                os.makedirs(final, exist_ok=True)
                for f in ("status.json",):
                    try:
                        shutil.copy(os.path.join(work, f), final)
                    except OSError:
                        pass
                proc.send_signal(signal.SIGTERM)
                proc.wait()
    shutil.rmtree(os.path.dirname(sock), ignore_errors=True)
    json.dump(state, open(os.path.join(work, "played.json"), "w"))
    print(f"{seen[0]} verdicts, {seen[1]} alerts, {seen[2]} reviews", file=plog, flush=True)


if __name__ == "__main__":
    main()
