FROM gcr.io/oss-fuzz-base/base-builder-go:v1@sha256:1d15ec4a7db955e9d7c4d0fff6d8772facd8da5a68f6f38f3ec27c29e9cd8b4f
COPY . $SRC/go-codepair
WORKDIR $SRC/go-codepair
COPY .clusterfuzzlite/build.sh $SRC/build.sh
