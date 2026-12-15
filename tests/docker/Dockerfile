FROM debian:bookworm-slim
COPY target/debug/hyrax-fakecli /usr/local/bin/hyrax-fakecli
RUN ln -s hyrax-fakecli /usr/local/bin/claude && ln -s hyrax-fakecli /usr/local/bin/codex && ln -s hyrax-fakecli /usr/local/bin/grok
