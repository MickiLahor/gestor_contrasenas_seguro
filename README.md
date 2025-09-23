# Gestor de Contraseñas (CLI)

Proyecto educativo en Python que almacena contraseñas cifradas localmente usando AES-GCM y una clave maestra derivada con Scrypt. Incluye CLI con comandos y un menú interactivo.

## Instalación
```bash
pip install -r requirements.txt
```

Requiere Python 3.9+.

## Uso
1) Inicializar el vault (crea `vault.db`):
```bash
python cli.py init
```
Sigue las instrucciones y define una clave maestra (mínimo 8 caracteres).

2) Menú interactivo:
```bash
python cli.py menu
```
En el menú podrás: agregar, listar, buscar, obtener, editar, eliminar, generar contraseña y exportar/importar.

3) Listar registros desde CLI directa:
```bash
python cli.py list
```

## Exportar / Importar
- Exportar (desde el menú): genera un archivo `backup.vault` con metadatos y registros cifrados.
- Importar (desde el menú): restaura `vault.db` a partir de un `backup.vault` válido.

Importante: el contenido exportado mantiene los ciphertexts cifrados; NO incluye la clave maestra.

## Seguridad (resumen)
- La clave maestra NUNCA se guarda; se deriva con Scrypt y se valida con un verificador derivado por HKDF (no se almacena la clave en sí).
- Cada contraseña se cifra con AES-GCM con nonce aleatorio, y AAD que liga sitio/usuario.
- Recomendado: usar una clave maestra larga (16+), única y no reutilizada.
- El archivo `vault.db` es local; realiza backups seguros y protégelos como datos sensibles.

## Buenas prácticas y validaciones
- Longitud mínima de clave maestra: 8 caracteres.
- Generación de contraseñas: longitud normalizada a [8, 128].
- Edición de registros: confirma longitud mínima y permite generación guiada.
- Importación de backups: validación del esquema antes de escribir en BD.

## Troubleshooting
- "El vault no está inicializado": ejecuta `python cli.py init`.
- "Clave maestra incorrecta": verifica may/min y teclado; si perdiste la clave, no es recuperable.
- Error al importar: revisa que el archivo sea un backup válido y no esté truncado.

## Comandos disponibles
```bash
python cli.py init    # Inicializa el vault
python cli.py list    # Lista registros (requiere clave maestra correcta)
```
El menú interactivo se encuentra en `cli_menu.py` y se invoca desde el subcomando `menu`.



