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
var SEND=B.add(0x273bf48);         // 0x10273bf48(x0=netop, w1=cmd, x2=payload, w3=len)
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
// 回包：ByTicket 处理 0x101c58a84，入参 x1=payload；读前 16 字节看 payload[0]
Interceptor.attach(B.add(0x1c58a84),{ onEnter:function(a){
  var d=hex(a[1],16); send({k:'RESP',name:'ByTicket',p0:a[1].readU32()}, d);
}});
'''
def on(msg,data):
    p=msg.get('payload',{})
    if p.get('k')=='REQ':
        log(f"REQ {p['name']} cmd=0x{p['cmd']:x} len={p['len']} "+(data.hex() if data else ''))
    elif p.get('k')=='RESP':
        log(f"RESP {p['name']} payload[0]={p['p0']} (==0 为成功) "+(data.hex() if data else ''))
    elif msg.get('type')=='error':
        log('ERR '+msg.get('description',''))

dev=frida.get_device_manager().add_remote_device('127.0.0.1:27042')
s=dev.attach('BreezeGame'); sc=s.create_script(JS); sc.on('message',on); sc.load()
log('=== pao_vuln_probe 挂载，开始观测 grant 请求 ===')
sys.stdin.read()
