from parser import parse_record


raise SystemExit(0 if parse_record("port=8080") == ("port", 8080) else 1)
