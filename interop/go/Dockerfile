FROM golang:1.22-alpine AS build
WORKDIR /app
COPY main.go .
RUN go mod init interop \
    && go mod tidy \
    && CGO_ENABLED=0 go build -o /interop .

FROM alpine:3.20
COPY --from=build /interop /interop
ENTRYPOINT ["/interop"]
