#!/usr/bin/env python3
# 守候 BreezeGame 出现→自动挂载（只读观测 + 本地通关 flag 强制，绝不改网络包）
import frida, time, json, datetime, os, sys
FORCE=int(os.environ.get('FORCE','1'))
LOG=open('/var/minis/shared/pao_auto.log','a',buffering=1)
def log(s):
    LOG.write(s+'\n'); print(s, flush=True)

JS=r'''
var B=Process.findModuleByName('BreezeGame').base;
var FORCE=%FORCE%, G=B.add(0x3a1d3e8), n=0;
function obj1d0(){ try{ var g=G.readPointer(); if(g.isNull())return null; return g.add(0x1d0).readPointer(); }catch(e){ return null; } }
function flag(){ var o=obj1d0(); if(!o) return -1; try{ return o.add(0xb).readU8(); }catch(e){ return -2; } }
send({k:'PTR', base:B.toString(), g:G.readPointer().toString(), o1d0:(obj1d0()||ptr(0)).toString(), flag:flag()});

Interceptor.attach(B.add(0x159b4c8), { onLeave: function(r){
  var v=r.toInt32(), o={k:'REASON', t:Date.now(), v:v, flag:flag()};
  if(FORCE && v===0x19){ r.replace(ptr(26)); o.patched=26; }
  send(o);
}});

Interceptor.attach(B.add(0x1c60610), { onEnter: function(a){
  var before=flag();
  var o={k:'BURST_ENTRY', t:Date.now(), before:before};
  if(FORCE && before===0){
    var ob=obj1d0();
    if(ob){ try{ ob.add(0xb).writeU8(1); o.forced=1; o.after=flag(); }catch(e){ o.err=''+e; } }
  }
  send(o);
}});

Interceptor.attach(B.add(0x159c750), { onEnter: function(a){
  var p=a[1], o={k:'CMD400_RESP', t:Date.now()};
  try{ o.f0=p.add(0).readU32(); o.f4=p.add(4).readU32(); o.f8=p.add(8).readU32(); o.fc=p.add(0xc).readU32(); }catch(e){ o.err=''+e; }
  send(o);
}});

Interceptor.attach(B.add(0x273bf48), { onEnter: function(a){
  n++; send({k:'NET', n:n, cmd:a[1].toInt32()&0xffff, len:a[3].toInt32()});
}});

Interceptor.attach(B.add(0x200cf88), { onEnter: function(a){
  try{ var m=a[1]; if(m.add(8).readU32()===9&&m.add(0xc).readU32()===41) send({k:'MSG941', t:Date.now(), flag:flag()}); }catch(e){}
}});
send({k:'READY', force:FORCE});
'''

def on_msg(msg, data):
    log(datetime.datetime.now().strftime('[%H:%M:%S] ') + json.dumps(msg.get('payload', msg), ensure_ascii=False))

def main():
    dev = frida.get_device_manager().add_remote_device('127.0.0.1:27042')
    attached_pid = None
    log('AUTO: waiting for BreezeGame...')
    while True:
        try:
            procs = [p for p in dev.enumerate_processes() if p.name == 'BreezeGame']
            if procs and procs[0].pid != attached_pid:
                pid = procs[0].pid
                s = dev.attach(pid)
                sc = s.create_script(JS.replace('%FORCE%', str(FORCE)))
                sc.on('message', on_msg)
                sc.load()
                attached_pid = pid
                log('AUTO: ATTACHED pid=%d force=%d' % (pid, FORCE))
            elif not procs and attached_pid:
                attached_pid = None
                log('AUTO: BreezeGame exited, waiting again...')
        except Exception as e:
            log('AUTO: err %s' % e)
            attached_pid = None
        time.sleep(3)

if __name__ == '__main__':
    sys.exit(main())
