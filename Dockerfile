# 1. Build Stage: Golang을 포함한 이미지에서 빌드
FROM golang:1.24-alpine AS builder

# 필수 패키지 설치
RUN apk update && apk add --no-cache \
    bash \
    git \
    make \
    ffmpeg \
    build-base

# 작업 디렉토리 설정
WORKDIR /app

# 프로젝트 파일 복사
COPY . .

RUN pwd
RUN ls

# Go 모듈 다운로드 및 빌드
RUN go mod tidy
RUN go generate ./...
RUN CGO_ENABLED=0 go build -o /app/mediamtx .


# 2. Run Stage: 경량 이미지로 실행 환경 만들기
# FROM alpine:latest
FROM nvcr.io/nvidia/cuda:12.0.0-cudnn8-runtime-ubuntu22.04

RUN apt-get update && \
    apt-get install -y --no-install-recommends \
    ca-certificates \
    bash \
    curl \
    ffmpeg \
    unzip \
    libstdc++6 \
    vim \
    man-db \
    && rm -rf /var/lib/apt/lists/*

# MinIO Client(mc) 설치
RUN mkdir -p /root/minio-binaries && \
    curl -s https://dl.min.io/client/mc/release/linux-amd64/mc \
    -o /root/minio-binaries/mc && \
    chmod +x /root/minio-binaries/mc

# 🔹 rclone 설치
RUN curl -O https://downloads.rclone.org/rclone-current-linux-amd64.zip && \
    unzip rclone-current-linux-amd64.zip && \
    cd rclone-*-linux-amd64 && \
    cp rclone /usr/bin/ && \
    chown root:root /usr/bin/rclone && \
    chmod 755 /usr/bin/rclone && \
    mkdir -p /usr/local/share/man/man1 && \
    cp rclone.1 /usr/local/share/man/man1/ && \
    mandb && \
    cd .. && rm -rf rclone-*-linux-amd64 rclone-current-linux-amd64.zip

# 환경 변수 설정
ENV PATH="/root/minio-binaries:${PATH}"

# 빌드된 바이너리 복사
COPY --from=builder /app/mediamtx /bin/mediamtx

# 설정 및 스크립트 복사
COPY mediamtx.yml /etc/mediamtx/mediamtx.yml
COPY rtsp_process.sh /bin/rtsp_process.sh
RUN chmod 777 /bin/rtsp_process.sh

ENV MTX_RTSPTRANSPORTS=tcp

ENTRYPOINT ["/bin/mediamtx"]