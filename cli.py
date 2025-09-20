from __future__ import annotations
import argparse


def main():
    parser = argparse.ArgumentParser(description="Gestor de Contraseñas (scaffolding)")
    parser.add_argument("--version", action="store_true", help="Muestra la versión")
    args = parser.parse_args()
    if args.version:
        print("gestor-contrasenas 0.1.0")
    else:
        parser.print_help()


if __name__ == "__main__":
    main()


