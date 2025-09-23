from __future__ import annotations
import getpass, sys, base64, os, time
import storage
from crypto_utils import derive_master_key, encrypt, decrypt, b64d, b64e, hkdf_expand, CipherBundle
from helpers import gen_password, estimate_strength


def _load_master_key() -> bytes:
    con = storage.connect()
    salt_b64 = storage.get_meta(con, "master_salt")
    verifier_b64 = storage.get_meta(con, "master_key_verifier")
    if not salt_b64 or not verifier_b64:
        print("El vault no está inicializado. Ejecuta 'python cli.py init' primero.")
        sys.exit(1)
    salt = base64.urlsafe_b64decode(salt_b64.encode())
    pw = getpass.getpass("Clave maestra: ").encode("utf-8")
    master_key = derive_master_key(pw, salt)
    verifier = b64e(hkdf_expand(master_key, b"master-verifier", length=32))
    if verifier != verifier_b64:
        print("Clave maestra incorrecta.")
        sys.exit(1)
    return master_key


def _pause():
    input("\n(Enter para continuar) ")


def _require_site_input(prompt: str) -> str:
    site = input(prompt).strip()
    if not site:
        print("El campo 'Sitio/Servicio' no puede estar vacío."); return ""
    if "|" in site:
        print("No uses el símbolo '|' en el nombre del sitio."); return ""
    return site


def _add(master_key: bytes) -> None:
    con = storage.connect()
    site = _require_site_input("Sitio/Servicio (único): ")
    if not site:
        return
    if storage.site_exists(con, site):
        print("Ese sitio ya existe. Usa 'Editar' si deseas actualizarlo.")
        return
    user = input("Usuario (opcional): ").strip()
    note = input("Nota (opcional): ").strip()
    pw = getpass.getpass("Contraseña (deja vacío para generar): ")
    if not pw:
        raw = input("Longitud (16 por defecto, min 8, max 128): ").strip()
        try:
            length = int(raw) if raw else 16
        except Exception:
            length = 16
        if length < 8:
            print("La longitud mínima es 8. Se usará 8."); length = 8
        if length > 128:
            print("La longitud máxima es 128. Se usará 128."); length = 128
        pw = gen_password(length=length, use_symbols=True)
    if len(pw) < 8:
        print("La contraseña debe tener al menos 8 caracteres."); return
    st = estimate_strength(pw)
    print(f"Generada. Fuerza: {st.label} (score={st.score})")
    aad = f"{site}|{user}".encode("utf-8")
    bundle = encrypt(pw.encode(), master_key, aad=aad)
    storage.add_secret(con, site, user, note, bundle)
    print("✓ Guardado.")


def _list(_mk: bytes) -> None:
    con = storage.connect()
    rows = storage.list_secrets(con)
    if not rows:
        print("(Vacío)"); return
    print(f"{'Sitio':25}  {'Usuario':20}  {'Creado':19}")
    print("-" * 25 + "  " + "-" * 20 + "  " + "-" * 19)
    for _id, site, user, ts in rows:
        fecha = time.strftime("%d-%m-%Y %H:%M:%S", time.localtime(ts))
        print(f"{site:25}  {(user or '-'):20}  {fecha}")


def _search(_mk: bytes) -> None:
    con = storage.connect()
    term = input("Buscar por fragmento de sitio/usuario: ").strip()
    if not term:
        print("Criterio vacío."); return
    rows = storage.search_secrets(con, term)
    if not rows:
        print("Sin coincidencias."); return
    print(f"{'Sitio':25}  {'Usuario':20}  {'Creado':19}")
    print("-" * 25 + "  " + "-" * 20 + "  " + "-" * 19)
    for _id, site, user, ts in rows:
        fecha = time.strftime("%d-%m-%Y %H:%M:%S", time.localtime(ts))
        print(f"{site:25}  {(user or '-'):20}  {fecha}")


def _get(master_key: bytes) -> None:
    con = storage.connect()
    site = _require_site_input("Sitio a consultar: ")
    if not site:
        return
    row = storage.get_secret(con, site)
    if not row:
        print("El sitio/servicio no existe."); return
    aad = f"{row['site']}|{row['username']}".encode('utf-8')
    plain = decrypt(CipherBundle(nonce=b64d(row['nonce']), ciphertext=b64d(row['ciphertext']), tag=b""), master_key, aad=aad)
    print(f"Usuario: {row['username'] or '-'}\nPassword: {plain.decode()}")


def _edit(master_key: bytes) -> None:
    con = storage.connect()
    site = _require_site_input("Sitio a editar: ")
    if not site:
        return
    if not storage.site_exists(con, site):
        print("El sitio/servicio no existe. Usa 'Agregar' para crearlo."); return
    print("Deja vacío lo que no quieras cambiar.")
    new_user = input("Nuevo usuario: ")
    new_note = input("Nueva nota: ")
    chg_pw = input("¿Cambiar contraseña? (s/N): ").lower().startswith("s")
    new_bundle = None
    if chg_pw:
        mode = input("¿Generar (G) o ingresar (I)? [G/i]: ").lower()
        if mode in ("g", "", None):
            raw = input("Longitud (16 por defecto, min 8, max 128): ").strip()
            try:
                length = int(raw) if raw else 16
            except Exception:
                length = 16
            if length < 8:
                print("La longitud mínima es 8. Se usará 8."); length = 8
            if length > 128:
                print("La longitud máxima es 128. Se usará 128."); length = 128
            new_pw = gen_password(length=length, use_symbols=True)
        else:
            new_pw = getpass.getpass("Nueva contraseña: ")
        if len(new_pw) < 8:
            print("La contraseña debe tener al menos 8 caracteres."); return
        st = estimate_strength(new_pw)
        print(f"Nueva generada. Fuerza: {st.label} (score={st.score})")
        effective_user = (new_user if new_user != '' else (storage.get_secret(con, site)['username'] or ''))
        aad = f"{site}|{effective_user}".encode("utf-8")
        new_bundle = encrypt(new_pw.encode(), master_key, aad=aad)
    changed = storage.update_secret(
        con,
        site,
        new_username=(new_user if new_user != '' else None),
        new_note=(new_note if new_note != '' else None),
        new_bundle=new_bundle,
    )
    print("✓ Actualizado." if changed else "Sin cambios.")


def _delete(_mk: bytes) -> None:
    con = storage.connect()
    site = _require_site_input("Sitio a eliminar: ")
    if not site:
        return
    if not storage.site_exists(con, site):
        print("El sitio/servicio no existe."); return
    y = input(f"¿Confirmas eliminar '{site}'? (escribe SI): ")
    if y == "SI" or y == "si":
        removed = storage.delete_secret(con, site)
        print("Eliminado." if removed else "No encontrado.")
    else:
        print("Cancelado.")


def _export_import(_mk: bytes) -> None:
    con = storage.connect()
    op = input("Escribe 'export' para exportar o 'import' para importar: ").strip().lower()
    if op == "export":
        blob = storage.export_vault(con)
        out = input("Archivo destino (backup.vault por defecto): ").strip() or "backup.vault"
        if os.path.exists(out):
            y = input("El archivo ya existe. ¿Sobrescribir? (SI para confirmar): ")
            if y != "SI":
                print("Cancelado."); return
        open(out, "wb").write(blob); print(f"✓ Exportado a {out}")
    elif op == "import":
        inp = input("Archivo origen (backup.vault): ").strip() or "backup.vault"
        if not os.path.exists(inp):
            print("No existe el archivo indicado."); return
        data = open(inp, "rb").read(); storage.import_vault(con, data); print("✓ Importado.")
    else:
        print("Opción inválida.")


def menu() -> None:
    master_key = _load_master_key()
    while True:
        print(
            """
===== Gestor de Contraseñas (Menú) =====
1) Agregar contraseña
2) Listar sitios
3) Buscar / Obtener (por fragmento)
4) Obtener por nombre exacto
5) Editar registro
6) Eliminar registro
7) Generar contraseña segura
8) Exportar / Importar
9) Salir
"""
        )
        op = input("Elige una opción [1-9]: ").strip()
        if   op == "1": _add(master_key); _pause()
        elif op == "2": _list(master_key); _pause()
        elif op == "3": _search(master_key); _pause()
        elif op == "4": _get(master_key); _pause()
        elif op == "5": _edit(master_key); _pause()
        elif op == "6": _delete(master_key); _pause()
        elif op == "7":
            pw = gen_password(16, True); st = estimate_strength(pw)
            print(f"Ejemplo: {pw}\nFuerza: {st.label} (score={st.score})\nSugerencia: {st.advice}"); _pause()
        elif op == "8": _export_import(master_key); _pause()
        elif op == "9": print("Hasta luego."); break
        else: print("Opción inválida.")


