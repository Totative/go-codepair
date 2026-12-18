FROM gcr.io/oss-fuzz-base/base-builder-go:v1@sha256:4f1b29681a20534bf9f387417a754f1e35958e0a73e2873fbeb7cd289e0519d4
COPY . $SRC/go-codepair
WORKDIR $SRC/go-codepair
COPY .clusterfuzzlite/build.sh $SRC/build.sh
