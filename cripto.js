/* cripto.js — cifrado y firmas. Lo usan la app, claves.html, el robot (cifrar.js) y la copia histórica.
   Aquí NO hay ninguna clave ni contraseña: solo el método.
     - Identidad de la persona: dos pares P-256 independientes, uno para CERRAR datos (ECDH) y otro para FIRMAR el paquete (ECDSA).
     - Paquete de claves cifradas (paquete.json): las claves públicas y las privadas CIFRADAS, en dos sobres independientes: uno se abre
       con la frase y otro con el código de recuperación. Va firmado completo: cambiar un solo carácter lo invalida.
     - Robot: tiene su propio par para firmar. La privada vive en un secret de GitHub; la pública está fijada en fijo.js y en el paquete.
     - Cada publicación se cierra con una clave de un solo uso (ECDH efímero + HKDF + AES-256-GCM) y va firmada por el robot.
     - Cambiar la frase NO cambia las claves privadas. Si alguien vio la frase hay que crear una identidad nueva. */
(function(raiz){
'use strict';
const C=raiz.crypto,s=C&&C.subtle,te=new TextEncoder(),td=new TextDecoder();
const V=3,VUELTAS=600000,BLOQUE=8192,DSA={name:'ECDSA',namedCurve:'P-256'},FIRMA={name:'ECDSA',hash:'SHA-256'},EC={name:'ECDH',namedCurve:'P-256'},B32='0123456789ABCDEFGHJKMNPQRSTVWXYZ';
class ErrorCripto extends Error{constructor(tipo,msg){super(msg);this.tipo=tipo}}      // tipo: 'secreto' | 'alterado' | 'firma' | 'rechazado' | 'formato' | 'otra-clave' | 'navegador'. Ningún mensaje repite lo que escribió la persona
const azar=n=>C.getRandomValues(new Uint8Array(n));
const une=(...a)=>{const r=new Uint8Array(a.reduce((n,x)=>n+x.length,0));let i=0;for(const x of a){r.set(x,i);i+=x.length}return r};
const b64=u=>{let t='';for(let i=0;i<u.length;i+=32768)t+=String.fromCharCode.apply(null,u.subarray(i,i+32768));return btoa(t)};
const noForma=()=>{throw new ErrorCripto('formato','El archivo no tiene el formato esperado.')};
const de64=t=>{let b;try{b=atob(t)}catch(_){noForma()}const u=new Uint8Array(b.length);for(let i=0;i<b.length;i++)u[i]=b.charCodeAt(i);if(b64(u)!==t)noForma();return u};      // una sola forma válida de escribir cada valor
const deUrl=t=>de64(t.replace(/-/g,'+').replace(/_/g,'/')+'='.repeat((4-t.length%4)%4));
const url64=u=>b64(u).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'');
const hex=u=>[...u].map(x=>x.toString(16).padStart(2,'0')).join('');
const sha=async u=>new Uint8Array(await s.digest('SHA-256',u));
function revisa(){if(!s)throw new ErrorCripto('navegador','Este navegador no permite cifrado aquí. Abre la página con https en Safari o Chrome.')}

/* ---------- secretos de la persona ---------- */
const sinAcento=t=>t.normalize('NFD').replace(/[\u0300-\u036f]/g,'').toLowerCase();
const palabrasDe=t=>sinAcento(String(t)).split(/[^a-z]+/).filter(Boolean);
const normFrase=t=>palabrasDe(t).join(' ');
function alAzar(max){const lim=Math.floor(4294967296/max)*max,b=new Uint32Array(1);do{C.getRandomValues(b)}while(b[0]>=lim);return b[0]%max}      // sin sesgo
function nuevaFrase(lista,n){if(!lista||lista.length!==2048||new Set(lista.map(sinAcento)).size!==2048)throw new ErrorCripto('formato','La lista de palabras está incompleta.');return Array.from({length:n||7},()=>lista[alAzar(lista.length)]).join(' ')}
function a32(u){let v=0,b=0,t='';for(const x of u){v=(v<<8)|x;b+=8;while(b>=5){t+=B32[(v>>>(b-5))&31];b-=5;v&=(1<<b)-1}}if(b)t+=B32[(v<<(5-b))&31];return t}
const control=async t=>a32((await sha(te.encode('leo-control'+t))).subarray(0,5)).slice(0,4);
async function nuevoCodigo(){const t=a32(azar(20));return (t+await control(t)).match(/.{4}/g).join('-')}                                              // 160 bits + 4 letras de control
const normCodigo=t=>String(t).toUpperCase().replace(/O/g,'0').replace(/[IL]/g,'1').replace(/[^0-9A-Z]/g,'');
async function codigoValido(t){const c=normCodigo(t);return c.length===36&&[...c].every(x=>B32.includes(x))&&await control(c.slice(0,32))===c.slice(32)}

/* ---------- sobres: la clave privada cerrada con la frase o con el código ---------- */
async function claveDeSecreto(texto,sal,vueltas){
  const k=await s.importKey('raw',te.encode(texto),'PBKDF2',false,['deriveKey']);
  return s.deriveKey({name:'PBKDF2',hash:'SHA-256',salt:sal,iterations:vueltas},k,{name:'AES-GCM',length:256},false,['encrypt','decrypt']);
}
const KDF='PBKDF2-SHA-256',USOS=['real','ensayo'];
/* lo que cada sobre deja autenticado además del secreto: versión, uso, claves públicas y cómo se derivó */
const adSobre=(p,so)=>te.encode(['leo|sobre',V,p.uso,p.cerrar,p.firmar,so.tipo,so.kdf,so.vueltas,so.sal].join('|'));
async function haceSobre(p,tipo,texto,d){
  const iv=azar(12),so={tipo,kdf:KDF,vueltas:VUELTAS,sal:b64(azar(16)),iv:b64(iv)},k=await claveDeSecreto(texto,de64(so.sal),VUELTAS);
  return {...so,dato:b64(new Uint8Array(await s.encrypt({name:'AES-GCM',iv,additionalData:adSobre(p,so)},k,d)))};
}
/* ---------- firmas ---------- */
const canonPaquete=p=>te.encode(JSON.stringify(['leo|paquete',V,p.uso,p.origen,p.cerrar,p.firmar,p.robot,p.sobres.map(x=>[x.tipo,x.kdf,x.vueltas,x.sal,x.iv,x.dato])]));
const canonArchivo=x=>te.encode(JSON.stringify(['leo|archivo',V,x.tipo,x.kid,x.epk,x.iv,x.c]));
const jwk=(pub,d)=>({kty:'EC',crv:'P-256',x:url64(pub.subarray(1,33)),y:url64(pub.subarray(33,65)),d:url64(d),ext:false});
const punto=t=>{const u=typeof t==='string'?de64(t):noForma();if(u.length!==65||u[0]!==4)noForma();return u};
async function firma(k,bytes){return b64(new Uint8Array(await s.sign(FIRMA,k,bytes)))}
async function firmaBien(pub,f,bytes){try{const u=de64(f);return u.length===64&&await s.verify(FIRMA,await s.importKey('raw',punto(pub),DSA,false,['verify']),u,bytes)}catch(_){return false}}
/* huella de la identidad: es lo que la persona aprueba. No depende de la frase; sí del uso (real o ensayo) */
const identidad=async p=>hex(await sha(te.encode(['leo|identidad',V,p.uso,p.cerrar,p.firmar].join('|'))));
const kidDe=async p=>(await identidad(p)).slice(0,16);
/* el paquete tiene exactamente estos campos: nada de más, nada de menos */
function forma(p){
  const mal=t=>{throw new ErrorCripto('formato',t||'El paquete de claves cifradas está incompleto o no es válido.')};
  if(!p||typeof p!=='object'||Array.isArray(p))mal();
  if((p.leo===1||p.leo===2)&&p.sobres)mal('Ese paquete es de una versión anterior. Hay que crear claves nuevas.');
  if(p.leo!==V)mal();if(!p.firma)throw new ErrorCripto('firma','El paquete de claves cifradas no está firmado.');
  if(Object.keys(p).sort().join()!=='cerrar,firma,firmar,leo,origen,robot,sobres,uso'||!USOS.includes(p.uso)||typeof p.origen!=='string'||!Array.isArray(p.sobres)||p.sobres.map(x=>x&&x.tipo).join()!=='frase,codigo')mal();
  try{
    for(const x of p.sobres)if(Object.keys(x).sort().join()!=='dato,iv,kdf,sal,tipo,vueltas'||x.kdf!==KDF||x.vueltas!==VUELTAS||de64(x.sal).length!==16||de64(x.iv).length!==12||de64(x.dato).length!==80)mal();
    punto(p.cerrar);punto(p.firmar);punto(p.robot);
  }catch(_){mal()}
  return p;
}
async function firmado(p){revisa();forma(p);if(!await firmaBien(p.firmar,p.firma,canonPaquete(p)))throw new ErrorCripto('firma','El paquete de claves cifradas fue modificado: su firma no corresponde.');return p}
/* validación estricta: además de estar bien firmado, tiene que ser EXACTAMENTE el aprobado. Todo se exige; nada se da por bueno si falta */
async function validaPaquete(p,{uso,origen,identidad:id,robot}={}){
  const no=t=>{throw new ErrorCripto('rechazado',t)};
  if(!USOS.includes(uso)||!origen||!/^[0-9a-f]{64}$/.test(id||'')||!robot)no('Falta configurar qué claves están aprobadas.');
  await firmado(p);
  if(p.uso!==uso)no(p.uso==='ensayo'?'Ese paquete es de un ensayo: no se usa para datos reales.':'Ese paquete es real: no se usa en un ensayo.');
  if(p.origen!==origen)no('Ese paquete se creó en otro dominio.');
  if(await identidad(p)!==id)no('Ese paquete no es de la identidad aprobada.');
  if(p.robot!==robot)no('Ese paquete espera otra clave del robot.');
  return p;
}
/* ---------- abrir el paquete ---------- */
async function dDe(p,secreto){                 // abre el sobre que corresponda; devuelve las dos claves privadas (32 + 32 bytes)
  await firmado(p);
  const esCodigo=await codigoValido(secreto),pal=palabrasDe(secreto);
  if(!esCodigo&&pal.length!==7)throw new ErrorCripto('secreto',/\d/.test(String(secreto))?'El código no está completo o tiene un error.':`La frase lleva 7 palabras; escribiste ${pal.length}.`);
  const so=p.sobres[esCodigo?1:0],k=await claveDeSecreto(esCodigo?normCodigo(secreto):pal.join(' '),de64(so.sal),so.vueltas);
  try{return {tipo:so.tipo,d:new Uint8Array(await s.decrypt({name:'AES-GCM',iv:de64(so.iv),additionalData:adSobre(p,so)},k,de64(so.dato)))}}
  catch(_){throw new ErrorCripto('secreto',(esCodigo?'Ese código no abre este paquete.':'Esa frase no abre este paquete.')+' Revisa si está bien escrito, o si el paquete es otra copia.')}
}
/* claves listas para usar, solo en memoria y en un formato que el código no puede exportar. Comprueba que hacen pareja con las públicas */
async function abrirLlaves(p,secreto){
  const {d}=await dDe(p,secreto);
  try{
    const pub=punto(p.cerrar),priv=await s.importKey('jwk',jwk(pub,d.subarray(0,32)),EC,false,['deriveBits']),yo=await s.importKey('raw',pub,EC,false,[]);
    const e=await s.generateKey(EC,false,['deriveBits']),a=await s.deriveBits({name:'ECDH',public:e.publicKey},priv,256),b=await s.deriveBits({name:'ECDH',public:yo},e.privateKey,256);
    if(!igual(new Uint8Array(a),new Uint8Array(b)))throw 0;
    const propia=await s.deriveKey({name:'HKDF',hash:'SHA-256',salt:pub,info:te.encode('leo-fantasy/3/preferencias')},await s.importKey('raw',await s.deriveBits({name:'ECDH',public:yo},priv,256),'HKDF',false,['deriveKey']),{name:'AES-GCM',length:256},false,['encrypt','decrypt']);
    return {kid:await kidDe(p),priv,pub,propia};
  }catch(_){throw new ErrorCripto('alterado','Las claves privadas del paquete no corresponden a las públicas.')}
  finally{d.fill(0)}
}
/* antes de entregar un paquete: abre con cada secreto que debe abrirlo y NO abre con los que ya no deben */
async function pruebaPaquete(p,abren,noAbren){
  for(const x of abren)try{await abrirLlaves(p,x)}catch(e){throw e.tipo?new ErrorCripto('alterado','La comprobación del paquete falló en este dispositivo.'):e}
  for(const x of noAbren){let abrio=true;try{await dDe(p,x)}catch(e){if(e.tipo!=='secreto')throw e;abrio=false}if(abrio)throw new ErrorCripto('alterado','El secreto anterior todavía abre el paquete nuevo. No lo uses.')}
}
/* ---------- crear y renovar ---------- */
async function par(alg,usos){const k=await s.generateKey(alg,true,usos),j=await s.exportKey('jwk',k.privateKey);return {pub:new Uint8Array(await s.exportKey('raw',k.publicKey)),d:deUrl(j.d)}}
const secretoRobot=async(p,r)=>JSON.stringify({leo:V,uso:p.uso,identidad:await identidad(p),robot:p.robot,clave:url64(r.d)});
async function sella(p,d){const {firma:_,...q}=p;return {...q,firma:await firma(await s.importKey('jwk',jwk(punto(p.firmar),d.subarray(32)),DSA,false,['sign']),canonPaquete(q))}}
/* identidad nueva: crea todo desde cero. Devuelve los secretos UNA vez; nadie los guarda. robot = texto para el secret ROBOT_FIRMA */
async function crearLlaves(lista,{uso,origen}={}){
  revisa();if(!USOS.includes(uso)||!origen)throw new ErrorCripto('formato','Falta decir para qué son las claves.');
  const E=await par(EC,['deriveBits']),F=await par(DSA,['sign','verify']),R=await par(DSA,['sign','verify']),d=une(E.d,F.d);
  try{
    const frase=nuevaFrase(lista,7),codigo=await nuevoCodigo(),p={leo:V,uso,origen,cerrar:b64(E.pub),firmar:b64(F.pub),robot:b64(R.pub),sobres:[]};
    p.sobres=[await haceSobre(p,'frase',normFrase(frase),d),await haceSobre(p,'codigo',normCodigo(codigo),d)];
    const llaves=await sella(p,d),robot=await secretoRobot(llaves,R);await pruebaPaquete(llaves,[frase,codigo],[]);await firmante(robot);
    return {llaves,frase,codigo,robot};
  }finally{for(const x of [E.d,F.d,R.d,d])x.fill(0)}
}
/* misma identidad, otro secreto. que: 'frase' | 'codigo' | 'ambos' | 'robot'. Lo que no cambia se conserva idéntico.
   Las copias viejas del paquete se siguen abriendo con los secretos viejos: eso no se puede evitar desde aquí */
async function renovar(p,secreto,lista,que){
  if(!['frase','codigo','ambos','robot'].includes(que))throw new ErrorCripto('formato','Falta elegir qué cambiar.');
  const {d,tipo}=await dDe(p,secreto);let R=null;
  try{
    const frase=que==='frase'||que==='ambos'?nuevaFrase(lista,7):null,codigo=que==='codigo'||que==='ambos'?await nuevoCodigo():null,reemplazado=que==='ambos'||que===tipo,q={...p};
    if(que==='robot'){R=await par(DSA,['sign','verify']);q.robot=b64(R.pub)}
    q.sobres=[frase?await haceSobre(p,'frase',normFrase(frase),d):p.sobres[0],codigo?await haceSobre(p,'codigo',normCodigo(codigo),d):p.sobres[1]];
    const llaves=await sella(q,d),robot=R?await secretoRobot(llaves,R):null;
    await pruebaPaquete(llaves,[frase,codigo,reemplazado?null:secreto].filter(Boolean),reemplazado?[secreto]:[]);
    return {llaves,frase,codigo,robot,reemplazado};     // reemplazado: el secreto con el que se entró se cambió, y se comprobó que ya no abre
  }finally{d.fill(0);if(R)R.d.fill(0)}
}
/* la clave con la que firma el robot, a partir del texto del secret ROBOT_FIRMA. Comprueba que firma de verdad con la pública que dice */
async function firmante(texto){
  let j;try{j=JSON.parse(texto);if(j.leo!==V||!USOS.includes(j.uso)||!/^[0-9a-f]{64}$/.test(j.identidad))throw 0;
    const k=await s.importKey('jwk',jwk(punto(j.robot),deUrl(j.clave)),DSA,false,['sign']),m=azar(32);if(!await firmaBien(j.robot,await firma(k,m),m))throw 0;
    return {k,uso:j.uso,identidad:j.identidad,robot:j.robot};
  }catch(_){throw new ErrorCripto('rechazado','Falta la clave con la que firma el robot, o no es válida.')}
}

/* ---------- cerrar y abrir datos ---------- */
async function llaveDe(priv,otra,epk,pub,tipo){
  const z=await s.deriveBits({name:'ECDH',public:await s.importKey('raw',otra,EC,false,[])},priv,256),h=await s.importKey('raw',z,'HKDF',false,['deriveKey']);
  return s.deriveKey({name:'HKDF',hash:'SHA-256',salt:une(epk,pub),info:te.encode('leo-fantasy/3/'+tipo)},h,{name:'AES-GCM',length:256},false,['encrypt','decrypt']);
}
const ad=(tipo,kid)=>te.encode(`leo|${V}|${tipo}|${kid}`);
const rellena=u=>{const r=new Uint8Array(Math.ceil((u.length+4)/BLOQUE)*BLOQUE);new DataView(r.buffer).setUint32(0,u.length);r.set(u,4);return r};
const vacia=u=>{const n=new DataView(u.buffer,u.byteOffset).getUint32(0);if(n>u.length-4)throw new ErrorCripto('alterado','El archivo está dañado.');return u.subarray(4,4+n)};
const igual=(a,b)=>a.length===b.length&&a.every((x,i)=>x===b[i]);
/* cierra bytes con la clave pública y comprueba, antes de devolver, que se pueden volver a abrir */
async function cerrar(p,tipo,datos){
  await firmado(p);const kid=await kidDe(p),pub=punto(p.cerrar);
  const ef=await s.generateKey(EC,false,['deriveBits']),epk=new Uint8Array(await s.exportKey('raw',ef.publicKey)),iv=azar(12),k=await llaveDe(ef.privateKey,pub,epk,pub,tipo);
  const c=new Uint8Array(await s.encrypt({name:'AES-GCM',iv,additionalData:ad(tipo,kid)},k,rellena(datos)));
  if(!igual(vacia(new Uint8Array(await s.decrypt({name:'AES-GCM',iv,additionalData:ad(tipo,kid)},k,c))),datos))throw new ErrorCripto('alterado','La comprobación del cifrado falló.');
  return {tipo,kid,epk,iv,c};
}
async function abrir(llave,x,tipo){
  if(x.kid!==llave.kid)throw new ErrorCripto('otra-clave','Los datos se cerraron con otras claves.');
  let p;try{const k=await llaveDe(llave.priv,x.epk,x.epk,llave.pub,tipo);p=await s.decrypt({name:'AES-GCM',iv:x.iv,additionalData:ad(tipo,x.kid)},k,x.c)}catch(_){throw new ErrorCripto('alterado','El archivo está dañado o alterado.')}
  return vacia(new Uint8Array(p));
}
/* publicación del robot: cifrada Y firmada. Sin firmante no hay publicación */
async function cerrarJSON(p,tipo,o,f){
  if(!f||!f.k)throw new ErrorCripto('rechazado','Falta la clave con la que firma el robot, o no es válida.');
  if(f.robot!==p.robot||f.uso!==p.uso||f.identidad!==await identidad(p))throw new ErrorCripto('rechazado','La clave del robot no corresponde a este paquete.');
  const x=await cerrar(p,tipo,te.encode(JSON.stringify(o))),j={leo:V,tipo,kid:x.kid,epk:b64(x.epk),iv:b64(x.iv),c:b64(x.c)};j.firma=await firma(f.k,canonArchivo(j));
  if(!await firmaBien(p.robot,j.firma,canonArchivo(j)))throw new ErrorCripto('firma','La firma del robot no se pudo comprobar.');return JSON.stringify(j);
}
/* la firma se revisa ANTES de descifrar, contra la clave pública fijada por quien llama. No hay forma de saltársela */
async function abrirJSON(llave,j,tipo,robot){
  if(!robot)throw new ErrorCripto('rechazado','Falta configurar qué claves están aprobadas.');
  if(!j||typeof j!=='object'||j.leo!==V||j.tipo!==tipo||typeof j.kid!=='string'||typeof j.c!=='string')noForma();
  if(!j.firma)throw new ErrorCripto('firma','Los datos no están firmados por tu robot.');
  if(Object.keys(j).sort().join()!=='c,epk,firma,iv,kid,leo,tipo')noForma();
  if(!await firmaBien(robot,j.firma,canonArchivo(j)))throw new ErrorCripto('firma','Los datos no están firmados por tu robot.');
  return JSON.parse(td.decode(await abrir(llave,{kid:j.kid,epk:de64(j.epk),iv:de64(j.iv),c:de64(j.c)},tipo)));
}
/* preferencias de la persona en su dispositivo: solo las abre quien ya entró */
async function cerrarPropio(llave,o){const iv=azar(12);return JSON.stringify({leo:V,iv:b64(iv),c:b64(new Uint8Array(await s.encrypt({name:'AES-GCM',iv,additionalData:ad('preferencias',llave.kid)},llave.propia,te.encode(JSON.stringify(o)))))})}
async function abrirPropio(llave,t){const j=JSON.parse(t);return JSON.parse(td.decode(await s.decrypt({name:'AES-GCM',iv:de64(j.iv),additionalData:ad('preferencias',llave.kid)},llave.propia,de64(j.c))))}
/* como archivo binario (la copia histórica). Lleva dentro el paquete: basta el archivo y la frase */
async function cerrarArchivo(p,datos){const x=await cerrar(p,'copia',datos),h=te.encode(JSON.stringify({llaves:p,epk:b64(x.epk),iv:b64(x.iv),sha:hex(await sha(datos))})),n=new Uint8Array(4);new DataView(n.buffer).setUint32(0,h.length);return une(te.encode('LEOCOPIA'),n,h,x.c)}
function lomo(u){if(u.length<16||td.decode(u.subarray(0,8))!=='LEOCOPIA')throw new ErrorCripto('formato','Ese archivo no es una copia de la liga.');const n=new DataView(u.buffer,u.byteOffset+8,4).getUint32(0);let h;try{h=JSON.parse(td.decode(u.subarray(12,12+n)))}catch(_){throw new ErrorCripto('formato','La copia está dañada.')}return {h,c:u.subarray(12+n)}}
async function abrirArchivo(u,secreto,paqueteNuevo){
  const {h,c}=lomo(u),llave=await abrirLlaves(paqueteNuevo||h.llaves,secreto),p=await abrir(llave,{kid:await kidDe(h.llaves),epk:de64(h.epk),iv:de64(h.iv),c},'copia');
  if(hex(await sha(p))!==h.sha)throw new ErrorCripto('alterado','La copia no coincide con su huella.');return p;
}
/* ---------- memoria propia del robot: se cierra con una clave derivada de un secreto que ya tiene ---------- */
async function claveEstado(secreto){if(!secreto)throw new ErrorCripto('secreto','Falta el secreto del robot.');const h=await s.importKey('raw',te.encode(secreto),'HKDF',false,['deriveKey']);return s.deriveKey({name:'HKDF',hash:'SHA-256',salt:te.encode('leo-estado'),info:te.encode('1')},h,{name:'AES-GCM',length:256},false,['encrypt','decrypt'])}
async function cerrarEstado(secreto,o){const iv=azar(12);return JSON.stringify({leo:1,tipo:'estado',iv:b64(iv),c:b64(new Uint8Array(await s.encrypt({name:'AES-GCM',iv},await claveEstado(secreto),rellena(te.encode(JSON.stringify(o))))))})}
async function abrirEstado(secreto,j){return JSON.parse(td.decode(vacia(new Uint8Array(await s.decrypt({name:'AES-GCM',iv:de64(j.iv)},await claveEstado(secreto),de64(j.c))))))}
const Cripto={ErrorCripto,crearLlaves,abrirLlaves,renovar,forma,firmado,validaPaquete,identidad,firmante,cerrarJSON,abrirJSON,cerrarPropio,abrirPropio,cerrarArchivo,abrirArchivo,lomo,cerrarEstado,abrirEstado,nuevaFrase,nuevoCodigo,codigoValido,normFrase,normCodigo,palabrasDe,sinAcento,VUELTAS};
raiz.Cripto=Cripto;if(typeof module!=='undefined'&&module.exports)module.exports=Cripto;
})(typeof globalThis!=='undefined'?globalThis:this);
