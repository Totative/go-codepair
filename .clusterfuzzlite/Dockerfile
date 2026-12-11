FROM gcr.io/oss-fuzz-base/base-builder-go:v1@sha256:09aa2a034d12b1300ceb22e8b5daadce1d20d6d781cfa76513116c14a337cda4
COPY . $SRC/go-codepair
WORKDIR $SRC/go-codepair
COPY .clusterfuzzlite/build.sh $SRC/build.sh
