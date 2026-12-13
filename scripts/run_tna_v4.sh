#!/usr/bin/env bash
set -eo pipefail
cd "$(dirname "$0")/.."

root=results/experiment3/tofino
mkdir -p "$root" records
run=$(mktemp -d "$root/tna_v4_XXXXXX")
python3 scripts/build_tna_v4.py | tee "$run/verify.txt"
box=p4studio-build
sudo docker exec "$box" bash -lc 'source /root/setup-open-p4studio.bash && bf-p4c --version' | tee "$run/compiler.txt"
tmp=$(sudo docker exec "$box" mktemp -d /tmp/iot_tna.XXXXXXXX)
[[ "$tmp" =~ ^/tmp/iot_tna\.[a-zA-Z0-9]{8}$ ]] || exit 1
trap 'sudo docker exec "$box" rm -rf -- "$tmp" || true' EXIT
sudo docker cp p4/tofino/v4/. "$box:$tmp/"
for name in stats_guard joint_steps joint_lookup; do
    echo "===== $name ====="
    sudo docker exec "$box" bash -lc '
        source /root/setup-open-p4studio.bash || exit 1
        cd "$1" || exit 1
        mkdir "$2" || exit 1
        ulimit -c 0
        set +e
        timeout 300 bf-p4c --target tofino --arch tna -g -o "$2" "$2.p4" > "$2.stdout.log" 2>&1
        rc=$?
        mkdir -p "$2" || exit 1
        mv "$2.stdout.log" "$2/compile.log" || exit 1
        echo "$rc" > "$2/rc"
        find "$2" -type f -printf "%s %p\n" > "$2/files.txt"
        find "$2" -name tofino.bin -type f -size +0 -exec sha256sum {} + > "$2/bin.sha256"
        exit 0
    ' bash "$tmp" "$name"
    sudo docker exec "$box" bash -c '
        cd "$1" && find "$2" -type f \( -name rc -o -name "*.txt" -o -name "*.sha256" -o -name "compile.log" -o -name "stage_adv.log" -o -name "resources.json" -o -name "manifest.json" -o -name "bf-rt.json" -o -name "*resource*.log" -o -name "context.json" \) -print0 | tar -cf - --null -T -
    ' bash "$tmp" "$name" | tar --no-same-owner -xf - -C "$run"
    echo "rc=$(cat "$run/$name/rc")"
    if [[ ! -s "$run/$name/compile.log" ]]; then
        echo "编译器日志为空"
    else
        tail -n 24 "$run/$name/compile.log" | cut -c1-240
    fi
    sudo docker exec "$box" rm -rf -- "$tmp/$name"
done
python3 scripts/report_tna_v4.py "$run"
