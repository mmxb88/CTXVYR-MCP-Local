import json,subprocess
from pathlib import Path
META="io.modelcontextprotocol/protocolVersion"
def req(i,m,p):
 return dict(jsonrpc="2.0",id=i,method=m,params=p)
def verify(items,modern):
 args=["docker","run","--rm","-i","--network","none","--read-only","--tmpfs","/tmp:rw,nodev,nosuid,noexec,mode=1777,size=16m","--cap-drop","ALL","--security-opt","no-new-privileges","--memory","128m","--pids-limit","32","ctxvyr-glama-r119-local:post4"]
 p=subprocess.run(args,input="".join(json.dumps(x)+"\n" for x in items),capture_output=True,text=True,timeout=30)
 print("DOCKER_RUN_EXIT="+str(p.returncode))
 assert p.returncode==0,p.stderr[:600]
 result={r["id"]:r for r in map(json.loads,p.stdout.splitlines())}
 assert set(result)=={1,2,3}
 assert not any("error" in r for r in result.values()),result
 if not modern: assert result[1]["result"]["protocolVersion"]=="2025-11-25"
 assert {x["name"] for x in result[2]["result"]["tools"]}=={"audit","describe","inspect","lookup"}
 lookup=result[3]["result"]
 assert not lookup.get("isError",False), lookup
 print(("MODERN" if modern else "LEGACY")+"=PASS TOOLS=4 LOOKUP=PASS")
m={"_meta":{META:"2026-07-28"}}
query={"name":"lookup","arguments":{"keys":["example","nonexistent-demo-key"]}}
verify([req(1,"server/discover",m),req(2,"tools/list",m),req(3,"tools/call",query|m)],True)
verify([req(1,"initialize",{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"wire","version":"1"}}),dict(jsonrpc="2.0",method="notifications/initialized"),req(2,"tools/list",{}),req(3,"tools/call",query)],False)

