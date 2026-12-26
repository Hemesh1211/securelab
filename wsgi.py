"""WSGI entrypoint for Gunicorn and local development."""

from securelab import create_app

app = create_app()

if __name__ == "__main__":
    # Bind strictly to loopback for isolated local educational use
    app.run(host="127.0.0.1", port=5000, debug=False)
