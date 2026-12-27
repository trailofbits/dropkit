FROM mcr.microsoft.com/devcontainers/base:debian

SHELL ["/bin/bash", "-o", "pipefail", "-c"]

# Install uv
COPY --from=ghcr.io/astral-sh/uv:latest /uv /uvx /usr/local/bin/

# Switch to non-root user
USER vscode
WORKDIR /home/vscode

# Set environment variables
ENV PATH="/home/vscode/.local/bin:$PATH"
ENV DEVCONTAINER=true
ENV EDITOR=nano

# Persist zsh history in the mounted volume.
RUN echo "export HISTFILE=\"\$HOME/.zsh_history_data/.zsh_history\"" >> ~/.zshrc

WORKDIR /workspace
