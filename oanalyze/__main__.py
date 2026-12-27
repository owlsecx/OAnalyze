"""python -m oanalyze entry point."""
from .cli import parse_args, main_menu
from .modules import analyse_file, cli_crack
from .ui import C, color
import sys

def main():
    args = parse_args()
    if args.no_color:
        for attr in dir(C):
            if not attr.startswith("_") and isinstance(getattr(C, attr), str):
                setattr(C, attr, "")
    try:
        if args.crack is not None:
            sys.exit(cli_crack(args.crack, args.json))
        elif args.file:
            analyse_file(args.file)
        else:
            main_menu()
    except EOFError:
        print(color("\n\n  [✔] Goodbye! — owlsec.org\n", C.BOLDGREEN))
        sys.exit(0)
    except KeyboardInterrupt:
        print(color("\n\n  [!] Interrupted by user.\n", C.YELLOW))
        sys.exit(0)
    except BrokenPipeError:
        sys.exit(0)

if __name__ == "__main__":
    main()
