#!/usr/bin/env python3
# 观测结果界面星显：0x101c0c0f0 与两个调用点；不写入任何东西
import frida, time, json, datetime, os, sys
STAR = int(os.environ.get('STAR','3')); WRITE = int(os.environ.get('WRITE','0'))
LOG=open('/var/minis/shared/pao_res_ui.log','a',buffering=1)
def log(s): LOG.write(s+'\n'); print(s,flush=True)
JS=r'''
var B=Process.findModuleByName('BreezeGame').base;
var STAR=%STAR%, WRITE=%WRITE%;
var G=B.add(0x3a1d3e8);
var getReal=new NativeFunction(B.add(0x24c7eb4),'uint',['pointer']);
var setReal=new NativeFunction(B.add(0x24c8328),'pointer',['pointer','uint']);
function gd(){ try{ var g=G.readPointer(); if(g.isNull())return null; var d=g.add(0x180).readPointer(); return d.isNull()?null:d; }catch(e){ return null; } }
function dump(tag, self, flag){
  var o={k:tag,t:Date.now(),self:self?self.toString():'?',flag:flag};
  var d=gd(); o.gd = d?d.toString():'null';
  if(d){ try{ o.cc_before=getReal(d.add(0xcc)); }catch(e){o.e1=''+e;} }
  if(WRITE && d){ try{ setReal(d.add(0xcc),STAR); o.cc_after=getReal(d.add(0xcc)); }catch(e){o.e2=''+e;} }
  send(o);
}
Interceptor.attach(B.add(0x1c0c0f0),{onEnter:function(a){dump('RESULT_UI',a[0],a[1].toInt32());}});
Interceptor.attach(B.add(0x1c0c0c8),{onEnter:function(a){dump('CALLER_A',a[0],-1);}});
Interceptor.attach(B.add(0x1c58c1c),{onEnter:function(a){dump('CALLER_B',null,-1);}});
// 结算落库
Interceptor.attach(B.add(0x159c7e8),{onEnter:function(a){try{send({k:'AC4_WRITE',t:Date.now(),v:a[1].toInt32(),ra:this.returnAddress.sub(B).toString()});}catch(e){}}});
Interceptor.attach(B.add(0x14619d8),{onEnter:function(a){try{send({k:'AC4_W2',t:Date.now(),v:a[1].toInt32()});}catch(e){}}});
Interceptor.attach(B.add(0x1466cc0),{onEnter:function(a){try{send({k:'AC4_W3',t:Date.now(),v:a[1].toInt32()});}catch(e){}}});
send({k:'READY'});
'''
def m(msg,data): log(datetime.datetime.now().strftime('[%H:%M:%S] ')+json.dumps(msg.get('payload',msg),ensure_ascii=False))
dev=frida.get_device_manager().add_remote_device('127.0.0.1:27042')
p=[x for x in dev.enumerate_processes() if x.name=='BreezeGame'][0]
s=dev.attach(p.pid); sc=s.create_script(JS.replace('%STAR%',str(STAR)).replace('%WRITE%',str(WRITE)))
sc.on('message',m); sc.load(); log('RES_UI READY pid=%d write=%d'%(p.pid,WRITE))
while True: time.sleep(2)
