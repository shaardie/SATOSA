from unittest.mock import Mock, patch

import pytest
import requests

from satosa.context import Context
from satosa.exception import SATOSAConfigurationError
from satosa.exception import SATOSAError
from satosa.internal import AuthenticationInformation
from satosa.internal import InternalData
from satosa.micro_services.opa import OPA

URL = "https://opa.example.com/v1/data/satosa/attributes"


class TestOPA:
    def create_service(self, config=None):
        if config is None:
            config = {"requester1": {"url": URL, "auth_token": "secret"}}
        service = OPA(config, name="test_opa", base_url="https://satosa.example.com")
        service.next = lambda ctx, data: data
        return service

    def create_data(self, requester="requester1"):
        data = InternalData(auth_info=AuthenticationInformation())
        data.requester = requester
        data.subject_id = "subject"
        data.attributes = {"mail": ["user@example.com"], "department": ["IT"]}
        return data

    def create_context(self):
        context = Context()
        context.state = dict()
        return context

    def opa_response(self, body):
        response = Mock()
        response.json.return_value = body
        return response

    def test_attributes_are_replaced_by_the_result(self):
        data = self.create_data()
        result = {"mail": ["user@example.com"], "projects": ["a", "b"]}
        with patch("requests.post", return_value=self.opa_response({"result": result})):
            self.create_service().process(self.create_context(), data)

        assert data.attributes == result

    def test_request(self):
        data = self.create_data()
        attributes = dict(data.attributes)
        with patch("requests.post", return_value=self.opa_response({"result": {}})) as post:
            self.create_service().process(self.create_context(), data)

        post.assert_called_once_with(
            URL,
            json={"input": {"requester": "requester1", "subject_id": "subject", "attributes": attributes}},
            timeout=2,
            headers={"Authorization": "Bearer secret"},
        )

    def test_request_without_auth_token_and_with_timeout(self):
        config = {"requester1": {"url": URL, "timeout": "5"}}
        with patch("requests.post", return_value=self.opa_response({"result": {}})) as post:
            self.create_service(config).process(self.create_context(), self.create_data())

        assert post.call_args.kwargs["timeout"] == 5.0
        assert post.call_args.kwargs["headers"] == {}

    def test_default_configuration_is_used(self):
        config = {"requester1": {"url": "https://other.example.com"}, "default": {"url": URL}}
        with patch("requests.post", return_value=self.opa_response({"result": {}})) as post:
            self.create_service(config).process(self.create_context(), self.create_data("requester2"))

        assert post.call_args.args[0] == URL

    def test_attributes_are_unchanged_without_configuration_for_the_requester(self):
        data = self.create_data("requester2")
        attributes = dict(data.attributes)
        with patch("requests.post") as post:
            self.create_service().process(self.create_context(), data)

        post.assert_not_called()
        assert data.attributes == attributes

    def test_missing_url(self):
        with pytest.raises(SATOSAConfigurationError):
            self.create_service({"requester1": {"auth_token": "secret"}}).process(
                self.create_context(), self.create_data()
            )

    def test_timeout_is_not_a_number(self):
        config = {"requester1": {"url": URL, "timeout": "soon"}}
        with pytest.raises(SATOSAConfigurationError):
            self.create_service(config).process(self.create_context(), self.create_data())

    @pytest.mark.parametrize("error", [requests.Timeout("timed out"), requests.ConnectionError("refused")])
    def test_request_error(self, error):
        data = self.create_data()
        attributes = dict(data.attributes)
        with patch("requests.post", side_effect=error):
            with pytest.raises(SATOSAError, match="OPA request failed"):
                self.create_service().process(self.create_context(), data)

        assert data.attributes == attributes

    def test_error_status(self):
        response = self.opa_response({})
        response.raise_for_status.side_effect = requests.HTTPError("500 Server Error")
        with patch("requests.post", return_value=response):
            with pytest.raises(SATOSAError, match="OPA request failed: 500 Server Error"):
                self.create_service().process(self.create_context(), self.create_data())

    def test_invalid_json(self):
        response = Mock()
        response.json.side_effect = ValueError("no JSON")
        with patch("requests.post", return_value=response):
            with pytest.raises(SATOSAError, match="Invalid JSON from OPA"):
                self.create_service().process(self.create_context(), self.create_data())

    @pytest.mark.parametrize("body", [[], {}, {"result": None}, {"result": ["mail"]}, {"result": "mail"}])
    def test_response_without_result_object(self, body):
        data = self.create_data()
        attributes = dict(data.attributes)
        with patch("requests.post", return_value=self.opa_response(body)):
            with pytest.raises(SATOSAError, match="'result' object"):
                self.create_service().process(self.create_context(), data)

        assert data.attributes == attributes
