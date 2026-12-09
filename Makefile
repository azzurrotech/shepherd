BINARY  := shepherd
IMAGE   := azzurrotech/shepherd:latest

.PHONY: build test vet run init docker clean

build:
	go build -trimpath -o bin/$(BINARY) .

test:
	go test ./...

vet:
	go vet ./...

init:
	go run . --init

run:
	go run . -config shepherd.json

docker:
	docker build -t $(IMAGE) .

clean:
	rm -rf bin/
