FROM gcr.io/oss-fuzz-base/base-builder-go:v1@sha256:e94852ea1a2ab50a3a817f26c5583c3cb891ae2a38f3dcff630fe7f787dbe2f0
COPY . $SRC/go-codepair
WORKDIR $SRC/go-codepair
COPY .clusterfuzzlite/build.sh $SRC/build.sh
