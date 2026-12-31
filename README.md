# Fantasy

App personal de una liga de fantasy y el robot que actualiza sus datos.

- Los datos se publican cifrados y firmados en la rama `data`. Sin la frase o el código de recuperación no se pueden leer.
- `paquete.json` es el paquete de claves cifradas: lleva las claves públicas y las claves privadas cifradas. Las privadas solo se recuperan con la frase o con el código de recuperación.
- `fijo.js` dice qué claves están aprobadas. La app y el robot rechazan cualquier otra.
- Los secrets (ESPN_S2, ESPN_SWID, NTFY_TOPIC, LIGA_CFG, ROBOT_FIRMA) viven en la configuración del repositorio, nunca en el código.
- Los avisos de ntfy son tres textos fijos, sin nombres ni consejos, porque ese servicio no va cifrado.
- Este dominio es solo para esta app: no publicar aquí otros proyectos, porque compartirían almacenamiento.
