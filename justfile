default:
    @just --list

# build the binary into ./vigia
build:
    go build -o vigia ./cmd/vigia

# run the tests with the race detector and coverage
test:
    go test -race -covermode=atomic -coverprofile=coverage.out ./...

# run golangci-lint with the repository's config
lint:
    golangci-lint run -c .golangci.yml

# fail when go.mod or go.sum is not tidy
tidy-check:
    go mod tidy -diff

# check the release config
release-check:
    goreleaser check

# lint the workflows
actionlint:
    {{ if `command -v actionlint || true` == "" { "go run github.com/rhysd/actionlint/cmd/actionlint@v1.7.12" } else { "actionlint" } }}

# lint the Markdown files
markdownlint:
    pnpm dlx markdownlint-cli2@0.24.2

# what CI runs
ci: lint test tidy-check build release-check actionlint markdownlint

# check a store checkout: just check DIR
check store=".":
    go run ./cmd/vigia check --store {{ quote(store) }}

tidy:
    go mod tidy

update:
    go get -u ./... && go mod tidy

# build a release locally into ./dist without publishing
snapshot:
    goreleaser release --snapshot --clean
