from __future__ import annotations
import argparse, getpass, os, sys, base64, time
from crypto_utils import derive_master_key, b64e, hkdf_expand
import storage


def _input_master(prompt: str = "Clave maestra: ") -> bytes:
    pw = getpass.getpass(prompt).encode("utf-8")
    if len(pw) < 8:
        print("La clave maestra debe tener al menos 8 caracteres.", file=sys.stderr)
        sys.exit(1)
    return pw


def cmd_init(_args) -> None:
    if os.path.exists(storage.DB_PATH):
        print("Ya existe un vault (vault.db). Elimínalo si deseas reiniciar.")
        return
    salt = os.urandom(16)
    pw = _input_master("Definir clave maestra: ")
    master_key = derive_master_key(pw, salt)
    verifier = hkdf_expand(master_key, b"master-verifier", length=32)
    storage.init_store(b64e(salt), b64e(verifier))
    print("Vault inicializado.")


def _load_master_key() -> bytes:
    con = storage.connect()
    salt_b64 = storage.get_meta(con, "master_salt")
    verifier_b64 = storage.get_meta(con, "master_key_verifier")
    if not salt_b64 or not verifier_b64:
        print("El vault no está inicializado. Ejecuta 'init' primero.")
        sys.exit(1)
    salt = base64.urlsafe_b64decode(salt_b64.encode())
    pw = _input_master()
    master_key = derive_master_key(pw, salt)
    expected = b64e(hkdf_expand(master_key, b"master-verifier", length=32))
    if expected != verifier_b64:
        print("Clave maestra incorrecta.", file=sys.stderr)
        sys.exit(1)
    return master_key


def cmd_list(_args) -> None:
    _ = _load_master_key()
    con = storage.connect()
    rows = storage.list_secrets(con)
    if not rows:
        print("No hay registros.")
        return
    print(f"{'Sitio':25}  {'Usuario':20}  {'Creado':19}")
    print("-" * 25 + "  " + "-" * 20 + "  " + "-" * 19)
    for _id, site, user, ts in rows:
        fecha = time.strftime("%d-%m-%Y %H:%M:%S", time.localtime(ts))
        print(f"{site:25}  {(user or '-'):20}  {fecha}")


def main() -> None:
    parser = argparse.ArgumentParser(description="Gestor de Contraseñas (CLI)")
    sub = parser.add_subparsers(dest="cmd")

    sp = sub.add_parser("menu", help="Inicia el menú interactivo")
    def _cmd_menu(_args):
        from cli_menu import menu
        menu()
    sp.set_defaults(func=_cmd_menu)

    sp = sub.add_parser("init", help="Inicializa el vault")
    sp.set_defaults(func=cmd_init)

    sp = sub.add_parser("list", help="Lista entradas")
    sp.set_defaults(func=cmd_list)

    args = parser.parse_args()
    if not getattr(args, "cmd", None):
        parser.print_help()
        return
    args.func(args)


if __name__ == "__main__":
    main()


