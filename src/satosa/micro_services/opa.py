import logging

import requests

from .base import ResponseMicroService
from ..exception import SATOSAConfigurationError
from ..exception import SATOSAError
from ..util import get_dict_defaults

logger = logging.getLogger(__name__)

DEFAULT_TIMEOUT = 2


class OPA(ResponseMicroService):
    """
    A microservice that lets an Open Policy Agent (OPA) server decide which
    attributes are released to the requester.

    The microservice posts the requester, the subject id and the attributes of
    the response to the configured OPA data API endpoint. The `result` of the
    OPA response replaces the attributes of the response. Attributes that are
    not part of the result are not released.

    The request has the following format:

      ```json
      {"input": {"requester": "<requester>", "subject_id": "<id>", "attributes": {"<name>": ["<value>"]}}}
      ```

    and the OPA response has to be an object with a `result` object, which maps
    attribute names to their values.

    The configuration is wrapped in a dict that specializes the options per
    requester (SP/RP). The key "" or "default" is used for requesters without
    their own entry. If there is no configuration for a requester, the
    attributes are not changed.

    Example configuration:

      ```yaml
      config:
        requester1:
          url: https://opa.example.com/v1/data/satosa/attributes
          auth_token: secret-token
          timeout: 2
        default:
          url: https://opa.example.com/v1/data/satosa/default_attributes
      ```

    Options:
      - `url`: the OPA data API endpoint. Required.
      - `auth_token`: if set, it is sent as bearer token.
      - `timeout`: timeout of the request in seconds. Defaults to 2.
    """

    def __init__(self, config, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.config = config

    def process(self, context, data):
        requester = data.requester
        config = get_dict_defaults(self.config, requester)
        if not config:
            logger.debug("No OPA configuration for requester {}".format(requester))
            return super().process(context, data)

        url = config.get("url")
        if not url:
            msg = "OPA configuration for requester {} is missing 'url'".format(requester)
            logger.error(msg)
            raise SATOSAConfigurationError(msg)

        timeout = config.get("timeout", DEFAULT_TIMEOUT)
        try:
            timeout = float(timeout)
        except (TypeError, ValueError):
            msg = "The 'timeout' of the OPA configuration for requester {} is not a number".format(requester)
            logger.error(msg)
            raise SATOSAConfigurationError(msg)

        auth_token = config.get("auth_token")
        headers = {"Authorization": "Bearer {}".format(auth_token)} if auth_token else {}

        opa_input = {
            "input": {
                "requester": requester,
                "subject_id": data.subject_id,
                "attributes": data.attributes,
            }
        }
        # The attribute values are personal data and are not logged.
        logger.debug(
            "Calling OPA at {} for requester {} with attributes {}".format(
                url, requester, sorted(data.attributes)
            )
        )

        response = None
        try:
            response = requests.post(url, json=opa_input, timeout=timeout, headers=headers)
            response.raise_for_status()
        except requests.RequestException as e:
            msg = "OPA request failed: {}".format(e)
            logger.error(msg)
            raise SATOSAError(msg) from e

        try:
            opa_output = response.json()
        except ValueError as e:
            msg = "Invalid JSON from OPA: {}".format(e)
            logger.error(msg)
            raise SATOSAError(msg) from e

        if not isinstance(opa_output, dict) or not isinstance(opa_output.get("result"), dict):
            msg = "OPA response does not contain a 'result' object"
            logger.error(msg)
            raise SATOSAError(msg)

        data.attributes = opa_output["result"]
        logger.debug("OPA released the attributes {}".format(sorted(data.attributes)))

        return super().process(context, data)
