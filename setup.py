from setuptools import setup, find_namespace_packages
with open("README.md", encoding="utf-8") as fh:
    long_desc = fh.read()
setup(
    name="html-injector",
    version="2.0.0",
    description="Automated HTML Injection Vulnerability Scanner",
    long_description=long_desc,
    long_description_content_type="text/markdown",
    author="Security Research",
    license="MIT",
    packages=find_namespace_packages(),
    include_package_data=True,
    install_requires=["aiohttp>=3.9.0", "beautifulsoup4>=4.12.0", "lxml>=4.9.0"],
    python_requires=">=3.8",
    classifiers=[
        "Development Status :: 5 - Production/Stable",
        "Environment :: Console",
        "Intended Audience :: Information Technology",
        "License :: OSI Approved :: MIT License",
        "Operating System :: OS Independent",
        "Programming Language :: Python :: 3",
        "Topic :: Security :: Penetration Testing",
    ],
    entry_points={"console_scripts": ["html-injector=lib.entry:main"]},
)
