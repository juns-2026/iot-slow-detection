#!/usr/bin/env bash
set -eo pipefail
cd "$(dirname "$0")/.."

root=results/experiment3/tofino
mkdir -p "$root" records
run=$(mktemp -d "$root/tna_v18_XXXXXX")
mkdir -p p4/tofino/v18
python3 scripts/build_tna_v18.py
python3 -u scripts/replay_tna_v161.py | tee "$run/replay.log"
python3 -u scripts/replay_tna_v18.py | tee "$run/serial.log"
cp results/experiment3/budget_v18/*.csv "$run/"
cat "$run/rates.csv"
box=p4studio-build
sudo docker exec "$box" bash -lc 'source /root/setup-open-p4studio.bash && bf-p4c --version' | tee "$run/compiler.txt"
tmp=$(sudo docker exec "$box" mktemp -d /tmp/iot_tna.XXXXXXXX)
[[ "$tmp" =~ ^/tmp/iot_tna\.[a-zA-Z0-9]{8}$ ]] || exit 1
trap 'sudo docker exec "$box" rm -rf -- "$tmp" || true' EXIT
sudo docker cp p4/tofino/v18/. "$box:$tmp/"
compile_one() {
    local name=$1 limit=$2
    echo "===== $name ====="
    sudo docker exec "$box" bash -lc '
        source /root/setup-open-p4studio.bash || exit 1
        cd "$1" || exit 1
        mkdir "$2" || exit 1
        ulimit -c 0
        set +e
        timeout -k 15s "$3" bf-p4c --target tofino --arch tna --verbose 1 -o "$2" "$2.p4" > "$2.stdout.log" 2>&1 &
        worker=$!
        touch "$2.stdout.log"
        start=$SECONDS
        while kill -0 "$worker" 2>/dev/null; do
            echo "[$2] elapsed=$((SECONDS-start))s limit=${3}s log_bytes=$(wc -c < "$2.stdout.log")"
            ps -eo pid,etime,pcpu,rss,comm 2>/dev/null | grep -E "PID|p4c|bfas" || true
            tail -n 1 "$2.stdout.log" | cut -c1-160
            for ((k=0;k<20;k++)); do
                kill -0 "$worker" 2>/dev/null || break
                sleep 1
            done
        done
        wait "$worker"
        rc=$?
        echo "$((SECONDS-start))" > "$2/elapsed.txt"
        mkdir -p "$2" || exit 1
        mv "$2.stdout.log" "$2/compile.log" || exit 1
        echo "$rc" > "$2/rc"
        find "$2" -type f -printf "%s %p\n" > "$2/files.txt"
        find "$2" -name tofino.bin -type f -size +0 -exec sha256sum {} + > "$2/bin.sha256"
        exit 0
    ' bash "$tmp" "$name" "$limit" | tee "$run/$name.progress.txt"
    sudo docker exec "$box" bash -c '
        cd "$1" && find "$2" -type f \( -name rc -o -name "*.txt" -o -name "*.sha256" -o -name "compile.log" -o -name "stage_adv.log" -o -name "resources.json" -o -name "manifest.json" -o -name "bf-rt.json" -o -name "bfrt.json" -o -name "*resource*.log" -o -name "context.json" \) -print0 | tar -cf - --null -T -
    ' bash "$tmp" "$name" | tar --no-same-owner -xf - -C "$run"
    echo "rc=$(cat "$run/$name/rc")"
    if [[ ! -s "$run/$name/compile.log" ]]; then
        echo "编译器日志为空"
    else
        tail -n 24 "$run/$name/compile.log" | cut -c1-240
    fi
    sudo docker exec "$box" rm -rf -- "$tmp/$name"
}
for variant in n4 n8 n16 p4; do
    compile_one "$variant" 360
    grep -i 'uninitialized' "$run/$variant/compile.log" || true
done
python3 scripts/report_tna_v18.py "$run"
python3 scripts/build_tna_v18.py "$run"
if grep -q 'uninitialized' "$run"/*/compile.log; then echo "仍有初始化警告，需复核"; exit 2; fi
