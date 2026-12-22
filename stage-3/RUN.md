# Exposure Service (Stage 1)

## Build and Run (Docker)

```bash
docker build -t exposure:stage-1 .
docker run -d --rm -p 8080:8080 -e PORT=8080 exposure:stage-1
```

## Build and Run (Local Go)

```bash
go build -o exposure .
PORT=8080 DATA_DIR=./data ./exposure
```
