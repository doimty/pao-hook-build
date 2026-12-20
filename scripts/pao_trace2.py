#!/usr/bin/env python3
# 关卡内进度追踪 v2：所有 DebugGUI 读写都标注"归属对象 + 偏移"
# 用法：进关卡前挂着，进关卡跑动，日志里 value 递增的 (holder,off) 就是本关任务计数
import frida, time, json, datetime, os, sys
LOG=open('/var/minis/shared/pao_trace2.log','a',buffering=1)
def log(s): LOG.write(s+'\n'); print(s,flush=True)
JS=r'''
var B=Process.findModuleByName('BreezeGame').base;
var G=B.add(0x3a1d3e8);
function ptrs(){
  var r={lobby:'0', gd:'0', p188:'0'};
  try{ var g=G.readPointer(); if(!g.isNull()){ r.gd=g.toString();
       try{ r.lobby=g.add(0x1d0).readPointer().toString(); }catch(e){}
       try{ r.p188=g.add(0x188).readPointer().toString(); }catch(e){} } }catch(e){}
  return r;
}
var H=ptrs();
function owner(addr){
  var best=null;
  for(var name in H){
    var base=ptr(H[name]); if(base.isNull()) continue;
    try{ var off=addr.sub(base).toInt32(); if(off>=0 && off<0x80000){ if(!best||off<best[1]) best=[name,off]; } }catch(e){}
  }
  return best? (best[0]+'+'+best[1].toString(16)) : addr.toString();
}
var last={};
Interceptor.attach(B.add(0x24c8328), { onEnter: function(a){ send({k:'SET', t:Date.now(), at:owner(a[0]), v:a[1].toInt32()}); }});
Interceptor.attach(B.add(0x24c83e0), { onEnter: function(a){ send({k:'ADD', t:Date.now(), at:owner(a[0]), v:a[1].toInt32()}); }});
var M={};
Interceptor.attach(B.add(0x24c9590), { onEnter:function(a){ this.p=a[0]; }, onLeave: function(r){
  try{ M[owner(this.p)]=r.toInt32(); }catch(e){}
}});
setInterval(function(){
  var ch=[], tot=0;
  for(var k in M){ tot++;
    if(last[k]===undefined) last[k]=M[k];
    else if(last[k]!==M[k]){ ch.push([k,last[k],M[k]]); last[k]=M[k]; }
  }
  if(ch.length) send({k:'CHG', t:Date.now(), ch:ch.slice(0,20), tot:tot});
}, 1500);
send({k:'READY', bases:ptrs()});
'''
def m(msg,data):
    log(datetime.datetime.now().strftime('[%H:%M:%S] ')+json.dumps(msg.get('payload',msg),ensure_ascii=False))
dev=frida.get_device_manager().add_remote_device('127.0.0.1:27042')
att=None; log('TRACE2: waiting')
while True:
    try:
        ps=[x for x in dev.enumerate_processes() if x.name=='BreezeGame']
        if ps and ps[0].pid!=att:
            s=dev.attach(ps[0].pid); sc=s.create_script(JS); sc.on('message',m); sc.load()
            att=ps[0].pid; log('TRACE2 ATTACHED pid=%d'%att)
        elif not ps and att:
            att=None; log('TRACE2: exited')
    except Exception as e:
        log('err %s'%e); att=None
    time.sleep(3)
