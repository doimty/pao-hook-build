#!/usr/bin/env python3
import frida, time, json, datetime, os
LOG = open('/var/minis/shared/pao_net_watch2.log','a',buffering=1)
DUMP='/var/minis/shared/pkts'
os.makedirs(DUMP, exist_ok=True)
def log(s): LOG.write(s+'\n'); print(s, flush=True)
dev = frida.get_device_manager().add_remote_device('127.0.0.1:27042')
pid = [p.pid for p in dev.enumerate_processes() if p.name=='BreezeGame'][0]
s = dev.attach(pid)
JS = r'''
var B = Process.findModuleByName('BreezeGame').base;
var n = 0;
Interceptor.attach(B.add(0x273bf48), { onEnter: function(args) {
  n++;
  var cmd = args[1].toInt32() & 0xffff;
  var len = args[3].toInt32();
  var o = {n:n, t:Date.now(), cmd:cmd, len:len};
  try { o.bt = Thread.backtrace(this.context, Backtracer.ACCURATE).slice(0,3).map(function(p){ return p.sub(B).toString(); }); } catch(e){}
  if (len > 2000 && len < 60000) { send(o, args[2].readByteArray(len)); }
  else { if (len>0 && len<=64) o.hex = hexdump(args[2],{length:len,ansi:false}).replace(/\n/g,' '); send(o); }
}});
send({k:'READY'});
'''
sc = s.create_script(JS)
def onmsg(m,d):
    p=m.get('payload',m); ts=datetime.datetime.now().strftime('[%H:%M:%S] ')
    if isinstance(p,dict) and p.get('k')=='READY':
        log(ts+'NET_WATCH2 READY'); return
    data=m.get('data') or d
    if data:
        fn=f"{DUMP}/cmd{p.get('cmd')}_{p.get('n')}_{p.get('len')}.bin"
        open(fn,'wb').write(data); p['file']=fn
    log(ts+json.dumps(p, ensure_ascii=False))
sc.on('message', onmsg)
sc.load()
while True: time.sleep(2)
