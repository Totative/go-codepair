FROM gcr.io/oss-fuzz-base/base-builder-go:v1@sha256:a581faf82bde01749602d9fb004b59e1e49bb0e07513b8855964cfaca6872c74
COPY . $SRC/go-codepair
WORKDIR $SRC/go-codepair
COPY .clusterfuzzlite/build.sh $SRC/build.sh
