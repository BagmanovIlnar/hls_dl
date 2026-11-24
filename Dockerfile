FROM rust:1-slim-bookworm AS build
WORKDIR /app
COPY . .
RUN cargo build --release

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ffmpeg chromium \
    && rm -rf /var/lib/apt/lists/*
ENV CHROME_BIN=/usr/bin/chromium
# yt-dlp для YouTube: один статический бинарник под архитектуру образа,
# версия latest — YouTube часто ломает старые
ARG TARGETARCH
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl     && case "$TARGETARCH" in arm64|aarch64) S=_aarch64;; *) S=;; esac     && curl -fsSL -o /usr/local/bin/yt-dlp "https://github.com/yt-dlp/yt-dlp/releases/latest/download/yt-dlp_linux$S"     && chmod 755 /usr/local/bin/yt-dlp     && apt-get purge -y curl && apt-get autoremove -y && rm -rf /var/lib/apt/lists/*
COPY --from=build /app/target/release/hls-dl /usr/local/bin/hls-dl
WORKDIR /app
VOLUME /app/downloads
EXPOSE 8080
CMD ["hls-dl"]
