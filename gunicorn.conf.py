import os


bind = "0.0.0.0:8080"
workers = 1
worker_class = "gthread"
threads = 2
timeout = 25
graceful_timeout = 5
keepalive = 2
preload_app = False
accesslog = None
errorlog = "-"
capture_output = True
loglevel = os.environ.get("LOG_LEVEL", "info").lower()
