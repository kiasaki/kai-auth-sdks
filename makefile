.PHONY: test test-ci test-race

test: test-ci test-race

test-ci:
	test -z "$$(gofmt -l .)"
	go vet ./...
	go test ./...

# The race detector is too slow for every commit: CI runs it weekly. It needs cgo.
test-race:
	CGO_ENABLED=1 go test -race -count=1 ./...
