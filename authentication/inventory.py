from ipaddress import IPv4Network

PRIVATE_NETWORKS = tuple(
    IPv4Network(cidr) for cidr in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")
)
MAX_ADDRESSES = 256


def inventory_network(value):
    if not isinstance(value, str) or "/" not in value or len(value) > 19:
        raise ValueError("Geçerli bir IPv4 ağını CIDR biçiminde girin.")
    try:
        network = IPv4Network(value, strict=True)
    except ValueError as error:
        raise ValueError("Ağ adresini ve ağ maskesini kontrol edin.") from error
    if network.num_addresses > MAX_ADDRESSES or not any(
        network.subnet_of(block) for block in PRIVATE_NETWORKS
    ):
        raise ValueError("En çok 256 adres içeren özel bir IPv4 ağı seçin.")
    return network


def selected_networks(values, active):
    if not isinstance(values, list) or not values or len(values) > MAX_ADDRESSES:
        raise ValueError("En az bir etkin ağ seçin.")
    networks = list(dict.fromkeys(inventory_network(value) for value in values))
    if any(str(network) not in active for network in networks):
        raise ValueError("Yalnızca önceden tanımlı ve etkin ağlar seçilebilir.")
    if sum(network.num_addresses for network in networks) > MAX_ADDRESSES:
        raise ValueError("Seçili ağlar toplamda en fazla 256 adres içerebilir.")
    return networks
