from pathlib import Path
import subprocess
def sub(s,a,b):
    if s.count(a)!=1: raise SystemExit("版本不一致 "+a)
    return s.replace(a,b)
r=Path('scripts/run_tna_v1.sh').read_text()
r=sub(r,'for name in shell planter fixed counter encoded direct; do','''old="$root/tna_v1_E9WM4m"
echo "复用 $old 的四项成功编译" | tee "$run/reused.txt"
for name in shell planter fixed counter; do
    test "$(cat "$old/$name/rc")" = 0
    test -s "$old/$name/bin.sha256"
    cp -r "$old/$name" "$run/"
done
for name in encoded direct; do''')
r=sub(r,' > "$2/compile.log" 2>&1',' > "$2.stdout.log" 2>&1')
r=sub(r,'        echo "$rc"', '''        mkdir -p "$2" || exit 1
        mv "$2.stdout.log" "$2/compile.log" || exit 1
        echo "$rc"''')
r=sub(r,'    grep -iE \'error|unsupported|failed\' "$run/$name/compile.log" | head -5 || true','''    if [[ ! -s "$run/$name/compile.log" ]]; then
        echo "编译器日志为空"
    else
        tail -n 24 "$run/$name/compile.log" | cut -c1-240
    fi''')
r=sub(r,'report_tna_v1.py','report_tna_v1_retry.py')
s=Path('scripts/report_tna_v1.py').read_text()
s=sub(s,"obj=stage.get(name)","obj=stage.get(name,stage.get(name.rstrip('s')))")
s=sub(s,"(name,'units')","(name,'units',name.rstrip('s')+'_units',name.rstrip('s'),'rams' if name=='srams' else 'tcams')")
s=sub(s,"            data=[", """            if name=='planter':
                print('MAU keys',list(stages[0]))
                for k,v in stages[0].items():
                    if 'ram' in k.lower() or 'cam' in k.lower():
                        print(k,str(v)[:400])
            data=[""")
s=sub(s,"glob('*tna_v1.*')","glob('*tna_v1*')")
compile(s,'retry','exec')
subprocess.run(['bash','-n'],input=r,text=True,check=True)
Path('scripts/report_tna_v1_retry.py').write_text(s)
Path('scripts/run_tna_v1_retry.sh').write_text(r)
