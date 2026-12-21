
from src.services.secure_transport import create_app


def main():
    app = create_app()

    print("Starting Secure Communication Suite Server...")
    print("Server address: http://127.0.0.1:5000")
    print("Health endpoint: http://127.0.0.1:5000/health")

    app.run(
        host="127.0.0.1",
        port=5000,
        debug=False,
        use_reloader=False
    )


if __name__ == "__main__":
    main()
