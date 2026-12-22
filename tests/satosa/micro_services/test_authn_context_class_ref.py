import pytest

from satosa.context import Context
from satosa.exception import SATOSAAuthenticationError
from satosa.internal import AuthenticationInformation
from satosa.internal import InternalData
from satosa.micro_services.authn_context_class_ref import RequestAuthnContextClassRef
from satosa.micro_services.authn_context_class_ref import ResponseAuthnContextClassRef

MFA = "https://refeds.org/profile/mfa"
PASSWORD = "urn:oasis:names:tc:SAML:2.0:ac:classes:Password"


def create_context(**state):
    context = Context()
    context.state = dict(state)
    return context


class TestRequestAuthnContextClassRef:
    def create_service(self, config):
        service = RequestAuthnContextClassRef(config, name="test_request_accr", base_url="https://satosa.example.com")
        service.next = lambda ctx, data: data
        return service

    def create_data(self, requester):
        data = InternalData()
        data.requester = requester
        return data

    def test_accr_of_the_requester_is_stored_in_the_state(self):
        context = create_context()
        service = self.create_service({"requester1": {"accr": MFA}})

        service.process(context, self.create_data("requester1"))

        assert context.state[Context.KEY_TARGET_AUTHN_CONTEXT_CLASS_REF] == MFA

    def test_default_is_used_for_other_requesters(self):
        context = create_context()
        service = self.create_service({"requester1": {"accr": MFA}, "default": {"accr": PASSWORD}})

        service.process(context, self.create_data("requester2"))

        assert context.state[Context.KEY_TARGET_AUTHN_CONTEXT_CLASS_REF] == PASSWORD

    @pytest.mark.parametrize("config", [{}, {"requester1": {}}, {"requester1": {"accr": None}}])
    def test_no_accr_is_requested_without_configuration(self, config):
        context = create_context()

        self.create_service(config).process(context, self.create_data("requester1"))

        assert Context.KEY_TARGET_AUTHN_CONTEXT_CLASS_REF not in context.state


class TestResponseAuthnContextClassRef:
    def create_service(self):
        service = ResponseAuthnContextClassRef(config=None, name="test_response_accr", base_url="https://satosa.example.com")
        service.next = lambda ctx, data: data
        return service

    def create_data(self, auth_class_ref):
        return InternalData(auth_info=AuthenticationInformation(auth_class_ref=auth_class_ref))

    def test_requested_accr_is_provided(self):
        context = create_context(**{Context.KEY_TARGET_AUTHN_CONTEXT_CLASS_REF: MFA})
        data = self.create_data(MFA)

        assert self.create_service().process(context, data) is data

    def test_other_accr_is_denied(self):
        context = create_context(**{Context.KEY_TARGET_AUTHN_CONTEXT_CLASS_REF: MFA})

        with pytest.raises(SATOSAAuthenticationError) as e:
            self.create_service().process(context, self.create_data(PASSWORD))

        assert MFA in str(e.value.args[0])
        assert PASSWORD in str(e.value.args[0])

    def test_missing_accr_is_denied(self):
        context = create_context(**{Context.KEY_TARGET_AUTHN_CONTEXT_CLASS_REF: MFA})

        with pytest.raises(SATOSAAuthenticationError):
            self.create_service().process(context, self.create_data(None))

    @pytest.mark.parametrize("auth_class_ref", [PASSWORD, None])
    def test_no_check_without_requested_accr(self, auth_class_ref):
        data = self.create_data(auth_class_ref)

        assert self.create_service().process(create_context(), data) is data
