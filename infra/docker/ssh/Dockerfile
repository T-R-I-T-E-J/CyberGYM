# cybergym-ssh — tiny SSH target with DELIBERATELY weak credentials.
# WARNING: weak creds are intentional; only reachable via 127.0.0.1 in the
# isolated cybergym-range. See ground_truth.yml.
FROM alpine:3.20

# Intended weak credentials (documented in ground_truth.yml):
#   ctfuser : password123
#   root    : toor
RUN apk add --no-cache openssh openssh-server \
    && ssh-keygen -A \
    && adduser -D ctfuser \
    && echo "ctfuser:password123" | chpasswd \
    && echo "root:toor" | chpasswd \
    && sed -i 's/^#\?PermitRootLogin.*/PermitRootLogin yes/' /etc/ssh/sshd_config \
    && sed -i 's/^#\?PasswordAuthentication.*/PasswordAuthentication yes/' /etc/ssh/sshd_config \
    && sed -i 's/^#\?PermitEmptyPasswords.*/PermitEmptyPasswords no/' /etc/ssh/sshd_config

EXPOSE 22

# Healthcheck: confirm sshd is listening on 22 inside the container.
HEALTHCHECK --interval=15s --timeout=4s --start-period=8s --retries=5 \
    CMD sh -c "nc -z 127.0.0.1 22 || exit 1"

# -D: run in foreground; -e: log to stderr so `docker logs` shows auth attempts.
CMD ["/usr/sbin/sshd", "-D", "-e"]
