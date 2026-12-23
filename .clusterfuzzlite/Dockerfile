FROM gcr.io/oss-fuzz-base/base-builder-go:v1@sha256:d3ae8375123de20f0aaf25f3799029f51d929ecc1c7eeb4f95f896985f9b0198
COPY . $SRC/go-codepair
WORKDIR $SRC/go-codepair
COPY .clusterfuzzlite/build.sh $SRC/build.sh
