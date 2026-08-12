from optimizer import healthcheck


raise SystemExit(0 if healthcheck() == "ready" else 1)
