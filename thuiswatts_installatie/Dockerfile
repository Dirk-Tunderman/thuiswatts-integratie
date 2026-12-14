ARG BUILD_FROM
FROM $BUILD_FROM

# The integration as it ships in this repository (kept in sync by scripts/sync-addon.sh).
COPY custom_components/thuiswatts /thuiswatts/custom_components/thuiswatts
COPY run.sh /run.sh
RUN chmod a+x /run.sh

CMD ["/run.sh"]
