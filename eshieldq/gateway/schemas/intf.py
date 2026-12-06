#!/usr/bin/python3


import re

from pydantic import BaseModel, Field, field_validator

# IfaceRoleTypes is defined in inet (RouteModel needs it, and inet cannot import
# this module) and re-exported here, where its callers import it from.
from eshieldq.gateway.schemas.inet import IfaceRoleTypes as IfaceRoleTypes
from eshieldq.gateway.schemas.inet import IpSubnetModel

API_INTERFACES = "/interfaces"
API_INTERFACES_V1 = API_INTERFACES + "/v1"

VPP_MAC_ADDR_FIELD = Field(
    description="Interface MAC Address",
    examples=["00:11:22:33:44:55"],
    json_schema_extra={"vpp_api": "l2_address"},
)


class HostnameModel(BaseModel):
    hostname: str = Field(
        description="Hostname ",
        examples=["hostname"],
    )

    @field_validator("hostname")
    @classmethod
    def check_hostname(cls, hostname: str) -> str:
        if len(hostname) > 255:
            raise ValueError("Invalid Hostname - too long")

        if hostname[-1] == ".":
            # strip exactly one dot from the right, if present
            hostname = hostname[:-1]

        allowed = re.compile("(?!-)[A-Z0-9-]{1,63}(?<!-)$", re.IGNORECASE)
        if not all(allowed.match(x) for x in hostname.split(".")):
            raise ValueError("Invalid Hostname")

        return hostname


class VppIfIndex(BaseModel):
    sw_if_index: int = Field(
        description="Interface Index",
        examples=[0],
        json_schema_extra={"vpp_api": "sw_if_index"},
    )


class VppIfaceSettings(VppIfIndex):
    if_name: str = Field(
        description="Interface Name",
        examples=["eth0"],
        json_schema_extra={"vpp_api": "interface_name"},
    )

    if_type: str = Field(
        description="Interface Type",
        examples=["IF_API_TYPE_HARDWARE", "IF_API_TYPE_P2P", "IF_API_TYPE_SUBIF"],
        json_schema_extra={"vpp_api": "type"},
    )
    mac_addr: str = VPP_MAC_ADDR_FIELD

    flags: str = Field(
        description="Interface Flags",
        examples=[
            "IF_STATUS_API_FLAG_LINK_UP",
        ],
        json_schema_extra={"vpp_api": "flags"},
    )

    link_duplex: str = Field(
        description="Link Duplex",
        examples=["LINK_DUPLEX_API_FULL", "LINK_DUPLEX_API_HALF"],
        json_schema_extra={"vpp_api": "link_duplex"},
    )

    link_speed: int = Field(
        ge=0,
        description="Link Speed",
        examples=[1000],
        json_schema_extra={"vpp_api": "link_speed"},
    )

    link_mtu: int = Field(
        ge=0,
        description="Link MTU",
        examples=[1500],
        json_schema_extra={"vpp_api": "link_mtu"},
    )

    sub_id: int = Field(
        description="A number 0-N to uniquely identify this subif on super if",
        examples=[1],
        json_schema_extra={"vpp_api": "sub_id"},
    )

    sub_number_of_tags: int = Field(
        description="Number of tags (0 - 2)",
        examples=[0],
        json_schema_extra={"vpp_api": "sub_number_of_tags"},
    )

    vlanid: int = Field(
        description="VLAN ID", examples=[100], json_schema_extra={"vpp_api": "b_vlanid"}
    )


class IfaceSettings(VppIfaceSettings):
    ip_addrs: list[IpSubnetModel] = Field(
        description="Interface IP Addresses",
        default=[],
    )
    interface_role: IfaceRoleTypes = Field(description="Interface Role")


class IfaceRoleSet(BaseModel):
    wan_mac_addr: str = VPP_MAC_ADDR_FIELD
    lan_mac_addr: str = VPP_MAC_ADDR_FIELD


class IfaceRoleCandidate(BaseModel):
    """An interface the WAN or LAN role can be given to."""

    if_name: str = Field(
        description="The gateway's own name for the interface, as shown on the serial console",
        examples=["eth1"],
    )
    mac_addr: str = VPP_MAC_ADDR_FIELD
    ipv4_addrs: list[str] = Field(
        default=[],
        description="The interface's IPv4 addresses (on Azure, its private IP addresses); "
        "empty when none is known",
        examples=[["198.51.100.4"]],
    )


class IfaceRoleChoice(BaseModel):
    """Whether the WAN and LAN interfaces must be chosen, and from which."""

    pending: bool = Field(
        description="True when the gateway could not choose its WAN and LAN interfaces at "
        "boot: VPN traffic is stopped until they are assigned and the gateway is rebooted",
    )
    reason: str | None = Field(
        default=None,
        description="Why the gateway could not choose, as shown on the serial console",
    )
    candidates: list[IfaceRoleCandidate] = Field(
        default=[],
        description="The interfaces the WAN and LAN roles can be given to; two are needed",
    )
    chosen: IfaceRoleSet | None = Field(
        default=None,
        description="The WAN and LAN interfaces assigned since; a reboot applies them",
    )
    role_bound_config: list[str] = Field(
        default=[],
        description="What is saved against the WAN and LAN roles (interface addresses, "
        "routes, ACL rules, IPsec connections); it applies to the interfaces assigned",
        examples=[["1 interface address", "2 routes"]],
    )
