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
python -c "import cli; cli.main()"  # o
python cli.py menu                  # si invocas el menú desde otro contenedor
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
- La clave maestra NUNCA se guarda; se deriva con Scrypt y se valida con un verificador.
- Cada contraseña se cifra con AES-GCM con nonce aleatorio, y AAD que liga sitio/usuario.
- Recomendado: usar una clave maestra larga (16+), única y no reutilizada.
- El archivo `vault.db` es local; realiza backups seguros y protégelos como datos sensibles.

## Comandos disponibles
```bash
python cli.py init    # Inicializa el vault
python cli.py list    # Lista registros (requiere clave maestra correcta)
```
El menú interactivo se encuentra en `cli_menu.py` y se invoca desde el subcomando `menu`.



