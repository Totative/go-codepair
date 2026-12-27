FROM gcr.io/oss-fuzz-base/base-builder-go:v1@sha256:93a3b5744ecba47ca6eea0019b05f6b4f6d7d90ced07112d01c5ebe63a310eb3
COPY . $SRC/go-codepair
WORKDIR $SRC/go-codepair
COPY .clusterfuzzlite/build.sh $SRC/build.sh
