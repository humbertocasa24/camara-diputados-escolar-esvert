# Cámara de Diputados Escolar

Sistema de Gestión de Legislatura Estudiantil: asistencia, iniciativas, votaciones, historial y actas, con acceso por número de diputado y PIN.

## Cargos y permisos

| | Diputado | Presidente / Secretario | Administrador general |
|---|---|---|---|
| Ver su credencial e historial | Sí | Sí | Sí |
| Presentar iniciativas | Sí | Sí | Sí |
| **Votar** | **Sí** | No | No (vota desde su acceso de diputado) |
| Su asistencia se registra | Sí | Sí | Sí (si es diputado) |
| Iniciar/cerrar sesiones y pasar lista | No | Sí | Sí |
| Habilitar y cerrar votaciones | No | Sí | Sí |
| Administrar partidos, diputados, cargos y PIN | No | No | Sí |

El administrador tiene **dos PIN**: uno de diputado y otro de administrador (más largo). Solo existe un presidente y un secretario activos a la vez.

## Instalación

1. **Supabase → SQL Editor**: pega todo `schema.sql` y ejecútalo.
2. En el mismo archivo, al final, edita la línea `bootstrap_admin(...)` con tu número, nombre y PIN, ejecútala una vez y vuelve a comentarla. **No subas PIN reales a GitHub.**
3. Revisa que `config.js` tenga la URL y la clave *publishable* de tu proyecto.
4. Sube tu foto del colegio como `portada.jpg` (o cambia el nombre en `index.html`).
5. Publica con GitHub Pages (Settings → Pages). No abras `index.html` con doble clic: necesita servirse por `http(s)`. Para probar en tu computadora: `python3 -m http.server`.

## Seguridad

- Las tablas están cerradas (RLS sin políticas); todo pasa por funciones del servidor que validan PIN y cargo.
- PIN guardados con hash bcrypt. 5 intentos fallidos bloquean la cuenta 5 minutos.
- Los resultados de una votación solo se muestran al cerrarla.
- Las sesiones de acceso duran 12 horas y se cierran al cerrar la pestaña.

## Archivos

- `index.html` · portada, accesos y pantallas por cargo
- `app.js` · lógica de la aplicación
- `style.css` · estilos
- `config.js` · URL y clave pública de Supabase
- `schema.sql` · base de datos, permisos y funciones
