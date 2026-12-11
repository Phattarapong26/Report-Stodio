FROM rust:1-bookworm AS builder

WORKDIR /app
COPY Cargo.toml Cargo.lock ./
COPY src ./src

RUN cargo test && cargo build --release

FROM debian:bookworm-slim

RUN apt-get update && apt-get install -y --no-install-recommends \
    python3 \
    python3-pip \
    python3-docx \
    python3-pil \
    libreoffice-writer \
    fontconfig \
    ca-certificates \
    && pip3 install --no-cache-dir --break-system-packages pymupdf \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

COPY --from=builder /app/target/release/va-report /app/va-report
COPY vendor /app/vendor

RUN mkdir -p /usr/local/share/fonts/thsarabun /app/data/va_out \
    && cp /app/vendor/fonts/*.ttf /usr/local/share/fonts/thsarabun/ \
    && fc-cache -f

ENV VA_RENDERER=/app/vendor/scripts \
    VA_KB_PATH=/app/data/kb.sqlite

EXPOSE 8787

CMD ["/bin/sh", "-c", "if [ ! -f /app/data/kb.sqlite ] || /app/va-report kb stats --kb /app/data/kb.sqlite | grep -qE '^kev\\s+0$'; then /app/va-report kb sync --kb /app/data/kb.sqlite || true; fi && exec /app/va-report serve --addr 0.0.0.0:8787 --out /app/data/va_out --kb /app/data/kb.sqlite"]
