/* cifrar.js — lo usa el robot. Cierra los datos con la clave pública del paquete aprobado y los firma con la clave del secret ROBOT_FIRMA. No puede abrirlos después.
   node cifrar.js publicar <claro.json> <estado.json> <carpeta>   escribe data.json y state.json YA cifrados (y nada si algo falla)
   node cifrar.js estado   <state.json> <salida.json>             recupera la memoria del robot (o deja una vacía) */
const fs=require('fs'),path=require('path'),Cripto=require(path.join(__dirname,'cripto.js')),FIJO=require(path.join(__dirname,'fijo.js'));
const lee=f=>JSON.parse(fs.readFileSync(f,'utf8')),secreto=()=>process.env.ESPN_S2||'';
/* última barrera: si algún nombre de la liga aparece en lo que se va a publicar, no se publica */
function seLee(texto,d){
  const n=new Set();for(const t of d.teams||[]){n.add(t.name);for(const r of t.r||[])n.add(r[0])}for(const r of [...(d.fa||[]),...(d.fs||[])])n.add(r[0]);
  for(const v of Object.values((d.cfg||{}).alias||{}))if(v.length>4)n.add(v);
  return [...n].some(x=>x&&x.length>4&&texto.includes(x))||/"(teams|roster|gold|pd)"/.test(texto);
}
async function publicar(claro,estado,dir){
  const p=lee(path.join(__dirname,'paquete.json')),d=lee(claro),e=lee(estado),f=await Cripto.firmante(process.env.ROBOT_FIRMA);
  // el robot solo trabaja con lo real, con la identidad que trae su secret, y solo si la app publicada espera exactamente lo mismo
  await Cripto.validaPaquete(p,{uso:'real',origen:FIJO.origen,identidad:f.identidad,robot:f.robot});
  if(FIJO.uso!=='real'||FIJO.identidad!==f.identidad||FIJO.robot!==f.robot)throw new Error('la app espera otras claves: fijo.js no coincide con ROBOT_FIRMA');
  const D=await Cripto.cerrarJSON(p,'datos',d,f),E=await Cripto.cerrarEstado(secreto(),e);
  if(JSON.stringify(await Cripto.abrirEstado(secreto(),JSON.parse(E)))!==JSON.stringify(e))throw new Error('la memoria del robot no se puede volver a abrir');
  if(seLee(D+E,d))throw new Error('hay texto legible en la salida');
  for(const [f,t] of [['data.json',D],['state.json',E]]){fs.writeFileSync(path.join(dir,f+'.tmp'),t)}
  for(const f of ['data.json','state.json'])fs.renameSync(path.join(dir,f+'.tmp'),path.join(dir,f));
  console.log('cifrado',D.length,'bytes');
}
async function estado(f,sale){let e={};try{const j=lee(f);e=j.leo===1?await Cripto.abrirEstado(secreto(),j):j}catch(_){}fs.writeFileSync(sale,JSON.stringify(e),{mode:0o600})}
const [que,...a]=process.argv.slice(2);
(que==='publicar'?publicar(...a):que==='estado'?estado(...a):Promise.reject(new Error('uso: publicar | estado'))).catch(e=>{console.error('CIFRADO:',e.message);process.exit(1)});
