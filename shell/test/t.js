const o=document.getElementById('o'),L=(n,v)=>{o.textContent+=n+': '+v+'\n'};
const old=localStorage.trip;L('run',old?'second':'first');localStorage.trip='{"n":1}';
let i={};try{i=JSON.parse(Phone.info())}catch(e){L('ERR',e)}L('info',i.ios?'ok':'FAIL');
L('save+sync',Phone.syncPlan(JSON.stringify([{at:Date.now()+6e4,title:'t',text:'x',url:''}])));
L('backup',Phone.open('http://x')==='плохая ссылка'?'ok':'FAIL');L('launch missing',Phone.launch('maps'));
window.got=(id,t,e)=>L('net '+id,t?'ok '+t.length:'FAIL '+e);Phone.get('a','https://api.github.com/zen',false);Phone.get('b','https://example.com/',false);
