from parser import parse_record


try:
    parse_record("port=8=080")
except ValueError:
    raise SystemExit(0)
raise SystemExit(1)
