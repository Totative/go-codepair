FROM gcr.io/oss-fuzz-base/base-builder-go:v1@sha256:637006806544485983266d85ac381017d622521e489ec27acd81bb8a0574f99c
COPY . $SRC/go-codepair
WORKDIR $SRC/go-codepair
COPY .clusterfuzzlite/build.sh $SRC/build.sh
