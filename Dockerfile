FROM scratch
COPY artifacts/backend/logman /usr/local/bin/logman
USER 65532:65532
EXPOSE 8080 8443
ENTRYPOINT ["/usr/local/bin/logman"]
CMD ["serve"]
