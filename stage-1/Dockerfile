FROM golang:1.23-alpine AS builder
WORKDIR /src
COPY go.mod main.go ./
RUN CGO_ENABLED=0 go build -o /out/exposure .

FROM alpine:3.20
WORKDIR /app
RUN mkdir -p /data
COPY --from=builder /out/exposure /app/exposure
ENV PORT=8080
ENV DATA_DIR=/data
EXPOSE 8080
CMD ["/app/exposure"]
