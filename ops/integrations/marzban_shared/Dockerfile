ARG MARZBAN_IMAGE
FROM ${MARZBAN_IMAGE}

COPY legacy/o3-agent/shared-node/subscription_links.py /code/app/subscription/o3_shared.py
COPY ops/integrations/marzban_shared/patch_source.py /usr/local/bin/o3-patch-marzban-subscriptions
RUN python /usr/local/bin/o3-patch-marzban-subscriptions /code/app/subscription/share.py \
    && rm /usr/local/bin/o3-patch-marzban-subscriptions

ENV O3_SHARED_SUBSCRIPTION_CONFIG=/var/lib/marzban/o3_shared_public.json
