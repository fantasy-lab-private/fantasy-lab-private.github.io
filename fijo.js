/* fijo.js — qué claves están aprobadas. Todo aquí es público. La app y el robot rechazan cualquier otra cosa,
   y también rechazan todo mientras falte un valor. Se cambia solo a mano, después de revisar la huella.
     uso        'real', o 'ensayo' en la versión de prueba con datos inventados
     origen     único dominio donde funciona la app
     repo       de dónde baja los datos
     identidad  huella de la identidad aprobada (la muestra claves.html)
     robot      clave pública con la que se verifica la firma del robot */
const FIJO=Object.freeze({uso:'real',origen:'https://fantasy-lab-private.github.io',repo:'fantasy-lab-private/fantasy-lab-private.github.io',identidad:'',robot:''});
if(typeof module!=='undefined'&&module.exports)module.exports=FIJO;
