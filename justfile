image := "ghcr.io/dotlabshq/auth-service"

build:
    pnpm update
    pnpm build

patch: build
    npm version patch --no-git-tag-version

# The image is built from the monorepo root with Dockerfile.workspace, against
# the workspace packages (@baseworks/*). The standalone Dockerfile (CI's image
# job) builds from this directory alone against the published packages:
#   docker build --platform linux/amd64 -t auth-service:<tag> .
build-docker tag="latest":
    docker build --platform linux/amd64 -f Dockerfile.workspace -t {{image}}:{{tag}} ../..

push-docker tag="latest":
    docker push {{image}}:{{tag}}

release-docker tag:
    just build-docker {{tag}}
    just push-docker {{tag}}

run tag="latest":
    docker run --rm -p 3000:3000 --env-file .env.local {{image}}:{{tag}}

dev:
    pnpm run dev
