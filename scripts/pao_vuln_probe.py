#!/usr/bin/env python3
# ReqPassLevelByTicket(0x4ad) / ByCrystal(0x47c) / Force(0x478/0x476) 漏洞观测
# 只读抓包：对每个 grant 请求记录 cmd/len/payload 及其回包，写 /var/minis/shared/pao_vuln.log
# 不改任何数据。重放/篡改请手动把捕获到的 payload 回灌(见文末)。
import frida, sys, time, datetime
LOG=open('/var/minis/shared/pao_vuln.log','a',buffering=1)
def log(s):
    t=datetime.datetime.now().strftime('%H:%M:%S.%f')[:-3]
    LOG.write(f'{t} {s}\n'); print(t,s,flush=True)

JS=r'''
var B=Process.findModuleByName('BreezeGame').base;
var SEND=B.add(0x273bf48);         // (x0=netop, w1=cmd, x2=payload, w3=len) 索引已核对
// 0x4ad(ByTicket) payload=8B {type(u32), levelId(u32)}; 0x47c(ByCrystal) len=4
var GRANT={0x4ad:'ReqPassLevelByTicket',0x47c:'ReqPassLevelByCrystal',
          0x478:'ReqPVELevelForcePrice',0x476:'ReqPurchaseForce',0x47e:'ReqStarExchangeReward'};
function hex(p,n){ try{ return Memory.readByteArray(p,n); }catch(e){ return null; } }
Interceptor.attach(SEND,{ onEnter:function(a){
  var cmd=a[1].toInt32()&0xffff, len=a[3].toInt32(), pay=a[2];
  if(GRANT[cmd]){
    var d=hex(pay,Math.min(len,256));
    send({k:'REQ',cmd:cmd,name:GRANT[cmd],len:len}, d);
  }
}});
// 回包：ByTicket 处理 0x101c58a84，x1=msg。
// payload[0] 三层解引用：[[msg+0x18]+0x20] 的 u32（反汇编 cbz w8 判是否 0 = 成功）。
// [msg+0xc] = 事件 cmd（0x1ae），顺便记下核对。
Interceptor.attach(B.add(0x1c58a84),{ onEnter:function(a){
  var msg=a[1], ev=-1, p0=-1, payptr=ptr(0);
  try{ ev=msg.add(0xc).readU32(); }catch(e){}
  try{
    var l1=msg.add(0x18).readPointer();
    payptr=l1.add(0x20).readPointer();
    p0=payptr.readU32();
  }catch(e){}
  var d=null; try{ if(!payptr.isNull()) d=hex(payptr,16); }catch(e){}
  send({k:'RESP',name:'ByTicket',ev:ev,p0:p0,pp:payptr.toString()}, d);
}});
'''
def on(msg,data):
    p=msg.get('payload',{})
    if p.get('k')=='REQ':
        log(f"REQ {p['name']} cmd=0x{p['cmd']:x} len={p['len']} "+(data.hex() if data else ''))
    elif p.get('k')=='RESP':
        log(f"RESP {p['name']} ev=0x{p.get('ev',0)&0xffff:x} payload[0]={p['p0']} (==0 为成功) pp={p.get('pp')} "+(data.hex() if data else ''))
    elif msg.get('type')=='error':
        log('ERR '+msg.get('description',''))

dev=frida.get_device_manager().add_remote_device('127.0.0.1:27042')
s=dev.attach('BreezeGame'); sc=s.create_script(JS); sc.on('message',on); sc.load()
log('=== pao_vuln_probe 挂载，开始观测 grant 请求 ===')
sys.stdin.read()
