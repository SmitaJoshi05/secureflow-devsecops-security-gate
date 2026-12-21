from sqlalchemy import URL, Engine, create_engine


def build_engine(url: URL) -> Engine:
    options = {"connect_timeout": 3} if url.get_backend_name() == "postgresql" else {}
    return create_engine(url, pool_pre_ping=True, connect_args=options, hide_parameters=True)
