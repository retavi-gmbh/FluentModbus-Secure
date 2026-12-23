FROM golang:1.22-alpine AS build
WORKDIR /app
COPY main.go .
# the version the harness was last run against
RUN go mod init interop \
    && go get github.com/simonvetter/modbus@v1.6.4 \
    && go mod tidy \
    && CGO_ENABLED=0 go build -o /interop .

FROM alpine:3.20
COPY --from=build /interop /interop
ENTRYPOINT ["/interop"]
