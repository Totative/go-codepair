FROM gcr.io/oss-fuzz-base/base-builder-go:v1@sha256:06dccdf0bf5ee50949093d97d33ccb3244b5163dfee7d4a785fbe9b53d8ebc8e
COPY . $SRC/go-codepair
WORKDIR $SRC/go-codepair
COPY .clusterfuzzlite/build.sh $SRC/build.sh
