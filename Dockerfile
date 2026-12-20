FROM golang:1.26-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/scrt ./cmd/scrt

FROM alpine:3.21
RUN apk add --no-cache ca-certificates && adduser -D -u 10001 scrt
USER scrt
COPY --from=build /out/scrt /usr/local/bin/scrt
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/scrt"]
CMD ["serve", "--listen", ":8080"]
