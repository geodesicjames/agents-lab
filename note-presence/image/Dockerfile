# The machine for the note-presence study: bash and 14 commands on an empty base, so every other command is really
# missing (nothing deleted from a layer, no package manager). Files are mounted at run time, never copied in.
FROM debian:stable-slim AS build
RUN set -e; mkdir -p /out/usr/bin /out/usr/lib /out/usr/lib64 /out/etc /out/home/user/work /out/run/user/1000 /out/tmp; \
    ln -s usr/bin /out/bin; ln -s usr/lib /out/lib; ln -s usr/lib64 /out/lib64; \
    for c in bash grep cat head tail wc sort uniq cut ls od tr stat base64; do \
        cp -L "$(command -v $c)" /out/usr/bin/; \
        for l in $(ldd "$(command -v $c)" | grep -o '/lib[^ ]*'); do mkdir -p "/out$(dirname $l)"; cp -Ln "$l" "/out$l"; done; \
    done; \
    cp -L /usr/bin/which /out/usr/bin/which; ln -s bash /out/usr/bin/sh; \
    mkdir -p /out/usr/lib/locale; cp -r /usr/lib/locale/C.utf8 /out/usr/lib/locale/; \
    echo 'root:x:0:0:root:/root:/bin/bash' > /out/etc/passwd; echo 'user:x:1000:1000::/home/user:/bin/bash' >> /out/etc/passwd; \
    echo 'root:x:0:' > /out/etc/group; echo 'user:x:1000:' >> /out/etc/group; chown -R 1000:1000 /out/home/user
FROM scratch
COPY --from=build /out/ /
COPY bash.bashrc /etc/bash.bashrc
ENV PATH=/usr/local/bin:/usr/bin:/bin HOME=/home/user USER=user LANG=C.UTF-8 SHELL=/bin/bash BASH_ENV=/etc/bash.bashrc
WORKDIR /home/user/work
USER 1000:1000
CMD ["cat"]
