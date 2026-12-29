FROM golang:1.22-alpine AS build
WORKDIR /src
COPY solution/ ./
RUN CGO_ENABLED=0 go build -o /svc .
FROM alpine:3.19
COPY --from=build /svc /svc
ENV PORT=8080 GRPC_PORT=50051
EXPOSE 8080 50051
ENTRYPOINT ["/svc"]
