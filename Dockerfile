# syntax=docker/dockerfile:1
# shepherd — security without identification (Azzurro Technology Inc., MIT)

FROM golang:1.27-alpine AS build
WORKDIR /src
COPY go.mod ./
COPY . .
RUN CGO_ENABLED=0 GOFLAGS="-trimpath" go build -ldflags="-s -w" -o /out/shepherd . \
    && go vet ./...

# distroless static: no shell, no package manager, non-root by default.
FROM gcr.io/distroless/static-debian12:nonroot
WORKDIR /app
COPY --from=build /out/shepherd /shepherd
COPY openapi/openapi.json ./openapi/openapi.json
EXPOSE 8080
ENTRYPOINT ["/shepherd"]
CMD ["-config", "/app/shepherd.json"]
