from setuptools import setup, find_packages

setup(
    name="network_scanner",
    version="2.0.0",
    author="Srikanth",
    license="MIT",
    packages=find_packages(exclude=["tests*"]),
    package_data={"dashboard": ["static/*"]},
    install_requires=["flask>=3.0"],
    extras_require={"raw": ["scapy>=2.5.0"]},
)
