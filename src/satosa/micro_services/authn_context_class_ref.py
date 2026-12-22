import logging

from .base import RequestMicroService
from .base import ResponseMicroService
from ..context import Context
from ..exception import SATOSAAuthenticationError
from ..util import get_dict_defaults

logger = logging.getLogger(__name__)


class RequestAuthnContextClassRef(RequestMicroService):
    """
    A microservice that requests an AuthnContextClassRef (ACR) from the
    authenticating provider, depending on the requester.

    The ACR is stored in the state, where backends read it to construct the
    authentication request. For example, the SAML2 backend uses it as the
    requested authentication context.

    The configuration is wrapped in a dict that specializes the options per
    requester (SP/RP). The key "" or "default" is used for requesters without
    their own entry. Requesters without an `accr` do not request an ACR.

    Example configuration:

      ```yaml
      config:
        requester1:
          accr: https://refeds.org/profile/mfa
        default: {}
      ```
    """

    def __init__(self, config, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.config = config

    def process(self, context, data):
        requester = data.requester
        accr = get_dict_defaults(self.config, requester).get("accr")
        if accr:
            logger.info("Requesting AuthnContextClassRef {} for requester {}".format(accr, requester))
            context.state[Context.KEY_TARGET_AUTHN_CONTEXT_CLASS_REF] = accr
        return super().process(context, data)


class ResponseAuthnContextClassRef(ResponseMicroService):
    """
    A microservice that denies the authentication if the provider did not
    authenticate with the AuthnContextClassRef (ACR) that was requested.

    It checks the ACR that was stored in the state, for example by
    `RequestAuthnContextClassRef`, against the ACR of the response. Without
    a requested ACR the response is not checked. This enforces the requested
    ACR even if the provider ignores it.

    The microservice has no configuration.
    """

    def process(self, context, data):
        expected = context.state.get(Context.KEY_TARGET_AUTHN_CONTEXT_CLASS_REF)
        if expected:
            got = data.auth_info.auth_class_ref
            if got != expected:
                msg = "Wrong authentication context, expected {} but got {}".format(expected, got)
                logger.info(msg)
                raise SATOSAAuthenticationError(context.state, msg)
        return super().process(context, data)
