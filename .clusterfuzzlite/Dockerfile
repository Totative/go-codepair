FROM gcr.io/oss-fuzz-base/base-builder-go:v1@sha256:d8d5d20bfaa5cab49ab4bdd652e693955f1f6ae0b66fe5ad02f4fca6072b1dc5
COPY . $SRC/go-codepair
WORKDIR $SRC/go-codepair
COPY .clusterfuzzlite/build.sh $SRC/build.sh
