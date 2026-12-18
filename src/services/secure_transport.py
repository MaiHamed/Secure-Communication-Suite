import ssl


MINIMUM_TLS_VERSION = ssl.TLSVersion.TLSv1_2


def create_server_context(certificate_file, private_key_file):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = MINIMUM_TLS_VERSION
    context.load_cert_chain(certfile=certificate_file, keyfile=private_key_file)
    return context


def create_client_context(certificate_authority_file):
    context = ssl.create_default_context(cafile=certificate_authority_file)
    context.minimum_version = MINIMUM_TLS_VERSION
    return context
