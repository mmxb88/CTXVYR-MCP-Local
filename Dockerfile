FROM python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 HOME=/nonexistent
WORKDIR /app
COPY --chown=65532:65532 aco/ /app/aco/
COPY ctxvyr-0.1.0a6.post4.dist-info/ /app/ctxvyr-0.1.0a6.post4.dist-info/
COPY LICENSE /app/LICENSE
USER 65532:65532
ENTRYPOINT ["python","-I","-B","-c","import sys; sys.path.insert(0,'/app'); from aco.cli import main; raise SystemExit(main())","mcp"]

