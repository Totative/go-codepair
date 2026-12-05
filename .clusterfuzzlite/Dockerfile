FROM gcr.io/oss-fuzz-base/base-builder-go:v1@sha256:d7f52f1bdb58aafce18d09c68c4eaf07586fe14cfe24ae6596ebcf0392c3b03f
COPY . $SRC/go-codepair
WORKDIR $SRC/go-codepair
COPY .clusterfuzzlite/build.sh $SRC/build.sh
