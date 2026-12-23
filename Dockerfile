FROM golang:1.27 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY main.go ./
COPY internal/ ./internal/
RUN CGO_ENABLED=0 go build -o /permit .

FROM node:24-trixie-slim
RUN apt-get update && apt-get install -y --no-install-recommends awscli ca-certificates git ripgrep && rm -r /var/lib/apt/lists/*
RUN npm install -g @openai/codex@0.179.0 @anthropic-ai/claude-code@2.1.353
COPY --from=build /permit /usr/local/bin/permit
USER node
WORKDIR /home/node
ENTRYPOINT ["permit", "_inside"]
