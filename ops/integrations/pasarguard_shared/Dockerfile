ARG PASARGUARD_BASE=pasarguard/panel:v5.4.1
FROM ${PASARGUARD_BASE}

ENV O3_SHARED_SUBSCRIPTION_CONFIG=/var/lib/pasarguard/o3_shared_public.json

COPY shared_o3.py /code/app/subscription/shared_o3.py
COPY patch_source.py /tmp/patch_pasarguard_shared.py
RUN python /tmp/patch_pasarguard_shared.py /code/app/subscription/share.py \
 && python -m py_compile /code/app/subscription/share.py /code/app/subscription/shared_o3.py
